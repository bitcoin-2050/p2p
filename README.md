# bitcoin2050-p2p

[![tests](https://github.com/bitcoin-2050/p2p/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/p2p/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-p2p)](https://crates.io/crates/bitcoin2050-p2p) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-p2p)](https://docs.rs/bitcoin2050-p2p) [![license](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/bitcoin-2050/p2p/blob/main/LICENSE)

![With bitcoin2050-p2p, your program calls a Bitcoin node, speaks its language, and gets the blocks, without being a node itself.](https://bitcoin2050.org/pictures/p2p/cover.svg)

Bitcoin nodes talk to each other directly: they say hello, announce blocks, ask for the ones they miss. This crate speaks that language, so that your program can call them and get the blocks, without being a node itself.

```sh
cargo add bitcoin2050-p2p
```

It builds a C library, that of the curve of Bitcoin's keys: a C compiler has to be there. You also need a node to call. The first commands of [our node](https://github.com/bitcoin-2050/node) start one with `-regtest`, a network of its own on your machine, and give it 101 blocks: type them all but the last, which stops it.

Paste this in `src/main.rs`, then `cargo run --release`:

```rust,no_run
use std::time::Duration;

use bitcoin2050_p2p::client::{call_node, fetch_block};
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_p2p::message::UserAgent;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::session::{LocalNode, sync_headers};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let patience = Duration::from_secs(30);
    let me = LocalNode::client(UserAgent::new(b"/my-explorer:0.1/".to_vec())?);
    let mut node = call_node("127.0.0.1:18444".parse()?, Network::Regtest, &me, patience)?;

    let mut chain = HeaderChain::new(Network::Regtest);
    sync_headers(&mut node, &mut chain, patience)?;
    let block = fetch_block(&mut node, chain.tip_hash(), patience)?;

    println!("block {}: {}", chain.tip_height(), chain.tip_hash());
    for output in block.transactions.iter().flat_map(|transaction| &transaction.outputs) {
        println!("    pays {}", output.value);
    }
    Ok(())
}
```

It asks for the chain, takes its last block, and prints what this one pays:

```text
block 101: 4babd2b37d863e1b20a406678fd4e7441af7c8d02487b4ffd1f5f6171c6e2f74
    pays 50.00000000 BTC
    pays 0.00000000 BTC
```

The second output pays nobody: it commits to the signatures of the block. Your hash will be another one. On the main network, call `127.0.0.1:8333` with `Network::Mainnet`: the headers of the whole chain come first, some 80 MB.

| You want to | Look at |
| --- | --- |
| fetch one block, by its hash | [one block](#fetch-one-block) |
| know the chain, and take its blocks by height | [the chain](#get-the-chain-from-a-node) |
| hear of each new block | [new blocks](#watch-the-blocks-arrive) |
| know that a node is still there | [an eye on a node](#keep-an-eye-on-a-node) |
| find other nodes | [a map of the network](#find-other-nodes) |
| answer calls instead of making them | [the other side](#answer-the-calls) |
| use `async`, or sockets of your own | [no socket inside](#handle-the-connections-yourself) |
| let two programs of yours talk | [your own messages](#let-two-programs-of-yours-talk) |
| know what an error or a silence means | [when something goes wrong](#when-something-goes-wrong) |
| compare it with other crates | [its speed](#speed) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/p2p/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

Use it when you want blocks without running a node on the spot: a wallet, a crawler that maps the network, a monitor that watches blocks arrive, a test that plays a misbehaving peer. Since 2024 these conversations can be encrypted (BIP324): `call_node` tries that first, and the older protocol, in clear, with a node that does not know it.

## Speed

| | **This crate** | Other | |
| --- | ---: | ---: | ---: |
| Encode 2,000 headers | **65.5 µs** | 321 µs, `bitcoin` | 4.9× faster |
| Decode 2,000 headers | **76.6 µs** | 327 µs, `bitcoin` | 4.3× faster |
| Encrypt and decrypt 1 MiB (BIP324) | **1.8 ms** | 3.7 ms, `bip324` | 2.1× faster |
| Encrypt and decrypt 250 bytes (BIP324) | **1.2 µs** | 1.3 µs, `bip324` | 1.08× faster |

One thread of a 64-bit ARM processor, `bitcoin` 0.32.103, `bip324` 0.11.1. Measure it again: `cargo bench`. Built with `lto = "fat"` and `codegen-units = 1`: put both in the `[profile.release]` of your program to get these times.

<!-- x86-64 -->
The same on an x86-64 processor:

| | **This crate** | Other | |
| --- | ---: | ---: | ---: |
| Encode 2,000 headers | **642 µs** | 879 µs, `bitcoin` | 1.4× faster |
| Decode 2,000 headers | **552 µs** | 812 µs, `bitcoin` | 1.5× faster |
| Encrypt and decrypt 1 MiB (BIP324) | **3.3 ms** | 8.0 ms, `bip324` | 2.4× faster |
| Encrypt and decrypt 250 bytes (BIP324) | **1.4 µs** | 2.4 µs, `bip324` | 1.7× faster |

<!-- end of x86-64 -->

## Fetch one block

You know its hash: `fetch_block` asks the node for it. This prints each transaction of block 1 of the main network, and what it pays:

```rust,no_run
use std::time::Duration;

use bitcoin2050_p2p::client::{call_node, fetch_block};
use bitcoin2050_p2p::message::UserAgent;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::session::LocalNode;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let patience = Duration::from_secs(30);
    let me = LocalNode::client(UserAgent::new(b"/my-explorer:0.1/".to_vec())?);
    let mut node = call_node("127.0.0.1:8333".parse()?, Network::Mainnet, &me, patience)?;

    let wanted = "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048".parse()?;
    let block = fetch_block(&mut node, wanted, patience)?;

    println!("block {}, {} transactions", block.block_hash(), block.transactions.len());
    for transaction in &block.transactions {
        println!("{}", transaction.txid());
        for output in &transaction.outputs {
            println!("    {}", output.value);
        }
    }
    Ok(())
}
```

What the node sends is checked before you get it: it is the block of that hash, with all its transactions and their witnesses, the part that holds the signatures. That it is in the chain with the most work is another question: [the headers](#get-the-chain-from-a-node) answer it.

Many nodes keep the last blocks alone, and [often say nothing](#when-something-goes-wrong) when they are asked for an old one: call one that has the whole chain.

## Get the chain from a node

![The node gives every header, each is checked, then you ask for the blocks by their height.](https://bitcoin2050.org/pictures/p2p/chain.svg)

A hash alone does not say whether a block is in the chain. Ask for the header of every block: each is checked, it must follow the one before and carry its proof of work. Then ask for the blocks by their height. `node` is what `call_node` gives, as in the first program:

```rust,no_run
use std::time::Duration;

use bitcoin2050_p2p::connection::PeerConnection;
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::session::{SessionError, download_blocks, sync_headers};

/// The last ten blocks of the chain.
fn last_blocks(node: &mut PeerConnection, patience: Duration) -> Result<(), SessionError> {
    let mut chain = HeaderChain::new(Network::Mainnet);
    sync_headers(node, &mut chain, patience)?;
    println!("height {}, block {}", chain.tip_height(), chain.tip_hash());

    let first = chain.tip_height().saturating_sub(9);
    let hashes: Vec<_> = (first..=chain.tip_height())
        .filter_map(|height| chain.hash_at(height))
        .collect();
    for block in download_blocks(node, &chain, &hashes, patience)? {
        println!("{} transactions", block.transactions.len());
    }
    Ok(())
}
```

On the node of the first program, with `Network::Regtest`:

```text
height 101, block 4babd2b37d863e1b20a406678fd4e7441af7c8d02487b4ffd1f5f6171c6e2f74
1 transactions
1 transactions
1 transactions
1 transactions
1 transactions
1 transactions
1 transactions
1 transactions
1 transactions
1 transactions
```

The headers of the main network are some 80 MB. `sync_headers` called again with the same chain asks only for the new ones.

## Watch the blocks arrive

Stay connected: the node says when it has a new block. When several come at once it names the last one only, so ask for the headers that follow yours, and take them all:

```rust,no_run
use std::time::Duration;

use bitcoin2050_p2p::client::{fetch_block, wait_for_blocks};
use bitcoin2050_p2p::connection::PeerConnection;
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_p2p::session::{SessionError, sync_headers};

/// Prints each block that comes after `chain`, which `sync_headers` brought up to date.
fn watch(node: &mut PeerConnection, chain: &mut HeaderChain) -> Result<(), SessionError> {
    let minute = Duration::from_secs(60);
    loop {
        // Empty after a minute without a block: wait again.
        if wait_for_blocks(node, minute)?.is_empty() {
            continue;
        }
        let known_height = chain.tip_height();
        let report = sync_headers(node, chain, minute)?;
        // Another branch may have won: its blocks start lower.
        let shared_height = report.reorganized_above.unwrap_or(known_height);
        for height in shared_height + 1..=chain.tip_height() {
            let Some(header) = chain.header_at(height) else { break };
            let block = fetch_block(node, header.block_hash(), minute)?;
            println!("{height} {} with {} transactions", header.block_hash(), block.transactions.len());
        }
    }
}
```

It prints a line for each block, as soon as the node has it:

```text
102 28882a4e13b640bd8aecfe0d9c81dfe1cd32f5bfd4209b1ac301e38527be6ac8 with 1 transactions
103 0f434d8c6135fa53fd9e7746509a17cbc3527413282c03cf8548cffd1abfc83d with 1 transactions
```

A block announced while you wait for something else is not lost: the next wait gives it.

## Keep an eye on a node

![A node that is alive answers a question; one that is frozen gives an error after a while.](https://bitcoin2050.org/pictures/p2p/still-there.svg)

A node that is frozen, or behind a cable that was cut, does not close the connection: it only stops talking. Ask it from time to time. This says what the node is, then each new block, and comes back with an error when the node is gone: call again a little later.

```rust,no_run
use std::net::SocketAddr;
use std::time::Duration;

use bitcoin2050_p2p::client::{call_node, ping, wait_for_blocks};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::session::{LocalNode, SessionError};

fn follow(address: SocketAddr, me: &LocalNode) -> Result<(), SessionError> {
    let ten_seconds = Duration::from_secs(10);
    let mut node = call_node(address, Network::Mainnet, me, ten_seconds)?;
    if let Some(version) = node.peer_version() {
        println!("{}, height {}", version.user_agent.to_display_text(), version.start_height);
    }
    loop {
        for block_hash in wait_for_blocks(&mut node, ten_seconds)? {
            println!("new block {block_hash}");
        }
        let answered_in = ping(&mut node, ten_seconds)?;
        println!("still there, answered in {answered_in:?}");
    }
}
```

While a block comes, then until the node stops:

```text
/Bitcoin2050:1.0.0/, height 101
still there, answered in 491.125µs
new block 28882a4e13b640bd8aecfe0d9c81dfe1cd32f5bfd4209b1ac301e38527be6ac8
still there, answered in 405.875µs
```

The error that ends it here is `the peer closed the connection`.

## Find other nodes

Each node knows the addresses of thousands of others, and gives some of them to whoever asks. From one to the next, that is how a map of the network is made:

```rust,no_run
use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::Duration;

use bitcoin2050_p2p::client::{ask_for_addresses, call_node};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::session::{LocalNode, SessionError};

/// Up to `wanted` nodes that answered, from the first one on. A map of the whole network takes threads: one for each call.
fn explore(first: SocketAddr, wanted: usize, me: &LocalNode) -> HashSet<SocketAddr> {
    let patience = Duration::from_secs(10);
    let mut to_call = VecDeque::from([first]);
    let mut heard_of = HashSet::from([first]);
    let mut answered = HashSet::new();
    while let Some(address) = to_call.pop_front() {
        let known = call_node(address, Network::Mainnet, me, patience)
            .and_then(|mut node| ask_for_addresses(&mut node, patience));
        let known = match known {
            Ok(known) => known,
            // Most addresses lead nowhere: a machine that is off, or behind a router.
            Err(SessionError::Connection(_) | SessionError::Timeout { .. }) => continue,
            Err(other) => {
                println!("{address}: {other}");
                continue;
            }
        };
        answered.insert(address);
        if answered.len() == wanted {
            break;
        }
        // Those of Tor and of other networks have no `socket_address`.
        for found in known.iter().filter_map(|node| node.socket_address()) {
            if heard_of.insert(found) {
                to_call.push_back(found);
            }
        }
    }
    answered
}
```

A node answers once for each connection. Anyone can write anything in a list of addresses: one is worth something when a node has answered there.

## Answer the calls

To test a wallet or a crawler, or to give your blocks to others, wait for the call instead of making it. The blocks come from another crate, `cargo add bitcoin2050-primitives`: `Block::decode_exact` makes one of its bytes, as nodes store and send them.

```rust
use std::net::TcpListener;
use std::time::Duration;

use bitcoin2050_p2p::connection::{ConnectionError, ConnectionSettings, PeerConnection};
use bitcoin2050_p2p::message::{HeadersMessage, NetworkMessage};
use bitcoin2050_p2p::session::{
    LocalNode, SessionError, answer_routine_message, complete_handshake,
};
use bitcoin2050_p2p::v2_transport::Role;
use bitcoin2050_primitives::{Block, BlockHash};

/// Gives `blocks`, a chain from its block 1 on, to one caller, until it leaves.
fn serve(
    listener: &TcpListener,
    settings: &ConnectionSettings,
    me: &LocalNode, // its `services` and its `start_height` say what you have
    blocks: &[Block],
) -> Result<(), SessionError> {
    let place_of = |hash: BlockHash| blocks.iter().position(|block| block.block_hash() == hash);
    let mut caller = PeerConnection::accept(listener, settings)?;
    complete_handshake(&mut caller, me, Role::Responder, Duration::from_secs(10))?;
    loop {
        match caller.receive() {
            // "I have these: what comes next?"
            Ok(NetworkMessage::GetHeaders(request)) => {
                let shared = request.locator.hashes().iter().find_map(|hash| place_of(*hash));
                let first = shared.map_or(0, |place| place + 1);
                let headers = blocks[first..].iter().take(2_000).map(|block| block.header);
                let answer = HeadersMessage::new(headers.collect()).map_err(SessionError::OwnMessage)?;
                caller.send(&NetworkMessage::Headers(answer))?;
            }
            Ok(NetworkMessage::GetData(request)) => {
                for entry in request.entries() {
                    if let Some(place) = place_of(BlockHash::from_hash(entry.hash)) {
                        caller.send(&NetworkMessage::Block(Box::new(blocks[place].clone())))?;
                    }
                }
            }
            Ok(other) => drop(answer_routine_message(&mut caller, other)?), // a `ping`, for instance
            Err(ConnectionError::PeerClosed) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
}
```

`accept` takes one call, encrypted or not: call it again in a loop, with a thread for each caller. The first block of a network is known to everyone, and never asked for.

## Let two programs of yours talk

When neither of them is a node of Bitcoin, take [`bitcoin2050-private-line`](https://github.com/bitcoin-2050/private-line): each program has a key of its own and knows who is at the other end, and the secret of a call also comes from ML-KEM-768, the standard of NIST made to resist a quantum computer. The connection of this crate does not resist one: it rests on the curve secp256k1, as BIP 324 asks, and whoever records your line today would read it the day such a computer exists.

It carries your own messages all the same, encrypted, under names of yours, twelve letters at most. Those of Bitcoin are taken, `block`, `ping`, `version` and some thirty others, and the crate reads sixteen of them as such: begin yours with `x-`. One message holds 4,000,000 bytes at most, and an error counts thirteen more, those of its name: cut what is larger in pieces.

```rust
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::connection::{ConnectionSettings, PeerConnection};
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::TransportKind;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The network has a meaning for nodes alone: both of yours give the same.
    let settings = ConnectionSettings::new(Network::Mainnet, Duration::from_secs(20));
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;

    let kitchen = thread::spawn(move || {
        let mut line = PeerConnection::accept(&listener, &settings)?;
        let heard = line.receive()?;
        line.shutdown()?;
        Ok::<_, bitcoin2050_p2p::connection::ConnectionError>(heard)
    });

    let settings = ConnectionSettings::new(Network::Mainnet, Duration::from_secs(20));
    let mut line = PeerConnection::connect(address, &settings, TransportKind::V2Encrypted)?;
    let order = MessageFrame { command: CommandName::from_text("x-order")?, payload: b"two soups".to_vec() };
    line.send_frame(&order)?;
    line.shutdown()?;

    let heard = kitchen.join().map_err(|_| "the kitchen stopped")??;
    assert_eq!(heard, NetworkMessage::Unknown(order));
    Ok(())
}
```

Nobody reads it on the way, and it does not say who is on the other side: somebody may stand between the two. Compare `session_id` on both, by a way you trust: it is the same only if nobody does. It is there once both have exchanged their keys, with the first message: before, and on a line in clear, it is `None`.

A connection belongs to one thread; `closer` lets another one end it. Keep as many closers as you like: a connection that you drop is closed at once all the same, and its closer then has nothing left to do. For one thread that listens and others that speak, look at [two threads on one line](#two-threads-on-one-line).

## Handle the connections yourself

![A Transport takes the bytes of your own socket, cut anyhow, and gives whole messages.](https://bitcoin2050.org/pictures/p2p/transport.svg)

With `async`, or thousands of peers, keep your own sockets. A `Transport` never touches the network: it takes the bytes you received, however they were cut, and gives the messages in them. Here two of them talk, encrypted:

```rust
use bitcoin2050_p2p::message::{NetworkMessage, PingNonce};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{Transport, TransportEvent};
use bitcoin2050_p2p::v2_transport::HandshakeSecrets;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut mine = Transport::new_v2_initiator(Network::Mainnet, HandshakeSecrets::generate()?);
    // Nodes that only know the older protocol call in clear, and start with `version`: it answers them in clear.
    let mut theirs = Transport::new_responder(Network::Mainnet, HandshakeSecrets::generate()?);

    // Queued now, sent once both have exchanged their keys.
    let ping = NetworkMessage::Ping(PingNonce(7));
    mine.queue_message(&ping.to_frame())?;
    let mut heard = None;
    while heard.is_none() {
        // In your program, a socket is between the two.
        for event in theirs.receive_bytes(&mine.take_bytes_to_send()).events {
            if let TransportEvent::Message(frame) = event {
                heard = Some(NetworkMessage::decode(&frame)?);
            }
        }
        if let Some(failure) = mine.receive_bytes(&theirs.take_bytes_to_send()).failure {
            return Err(failure.into()); // close the socket
        }
    }
    assert_eq!(heard, Some(ping));
    // They call in clear when there is none: nothing is encrypted then. Close the socket if you do not want that.
    assert!(theirs.session_id().is_some());
    // The same on both sides: nobody stands between them.
    assert_eq!(theirs.session_id(), mine.session_id());
    Ok(())
}
```

### Know of a block before all of it is here

A new block is announced by a `cmpctblock`: its header, then six bytes for each transaction. For a full block this makes 30 to 50 KB, which take several round trips to arrive: we measured 245 to 612 milliseconds between the first packet and the last, on the real network. The header is in the first one. After each `receive_bytes`, ask for it:

```rust
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::Transport;

/// What to do each time a socket gives some bytes.
fn on_bytes(connection: &mut Transport, bytes: &[u8]) {
    let received = connection.receive_bytes(bytes);
    // … the whole messages are in `received.events`, as ever.
    if let Some(header) = connection.block_header_ahead() {
        println!("block {} is on its way", header.block_hash());
    }
    drop(received);
}

fn main() {
    let mut connection = Transport::new_v1(Network::Mainnet);
    on_bytes(&mut connection, &[]);
}
```

It is `None` unless the header holds the work it claims, and that is all you know of it: nothing proves yet that your peer sent these 80 bytes, since the proof of a message comes with its end. Do not hold them against the peer if they turn out wrong, and check the header against your chain before you use it.

### Two threads on one line

A tunnel, or a chat, says things while it listens. One thread waits on the socket, and any other one speaks at once:

```rust
use std::error::Error;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Mutex, PoisonError};
use std::thread;

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::MessageFrame;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{Transport, TransportEvent};
use bitcoin2050_p2p::v2_transport::HandshakeSecrets;

struct Line {
    stream: TcpStream,
    transport: Mutex<Transport>,
    /// Held by the thread that writes, so that the bytes leave in the order in which they were encrypted.
    turn: Mutex<()>,
}

impl Line {
    fn new(stream: TcpStream, transport: Transport) -> Self {
        Self { stream, transport: Mutex::new(transport), turn: Mutex::new(()) }
    }

    /// From any thread. Before the keys are exchanged, the message waits, and leaves with them.
    fn say(&self, frame: &MessageFrame) -> Result<(), Box<dyn Error>> {
        self.transport.lock().unwrap_or_else(PoisonError::into_inner).queue_message(frame)?;
        Ok(self.write_what_waits()?)
    }

    /// The transport is not held while the socket waits: who listens goes on, even when the other end takes nothing.
    fn write_what_waits(&self) -> io::Result<()> {
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        let mut transport = self.transport.lock().unwrap_or_else(PoisonError::into_inner);
        let bytes = transport.take_bytes_to_send();
        drop(transport);
        (&self.stream).write_all(&bytes)
    }

    /// In one thread: gives each message to `hear`, until it answers no or the other end closes.
    fn listen(&self, mut hear: impl FnMut(MessageFrame) -> bool) -> Result<(), Box<dyn Error>> {
        let mut bytes = vec![0; 64 << 10];
        thread::scope(|scope| {
            loop {
                let count = (&self.stream).read(&mut bytes)?;
                if count == 0 {
                    return Ok(());
                }
                let mut transport = self.transport.lock().unwrap_or_else(PoisonError::into_inner);
                let was_open = transport.session_id().is_some();
                let received = transport.receive_bytes(&bytes[..count]);
                drop(transport);
                if !was_open {
                    // Our half of the keys, then what waited for them: megabytes, perhaps. Another thread writes
                    // them, or two ends that do this together would both stop reading, and wait for ever.
                    scope.spawn(|| self.write_what_waits());
                }
                for event in received.events {
                    if let TransportEvent::Message(frame) = event
                        && !hear(frame)
                    {
                        return Ok(());
                    }
                }
                if let Some(failure) = received.failure {
                    return Err(failure.into());
                }
            }
        })
    }
}

/// Says a lot while it hears a lot, and gives how many bytes came.
fn talk(line: &Line) -> Result<usize, Box<dyn Error>> {
    let piece = MessageFrame { command: CommandName::from_text("x-piece")?, payload: vec![7; 100_000] };
    let mut heard_bytes = 0;
    thread::scope(|scope| {
        let speaker = scope.spawn(|| {
            for _ in 0..100 {
                line.say(&piece).map_err(|error| error.to_string())?;
            }
            Ok::<_, String>(())
        });
        line.listen(|frame| {
            heard_bytes += frame.payload.len();
            heard_bytes < 10_000_000
        })?;
        speaker.join().map_err(|_| "a thread stopped")??;
        Ok(heard_bytes)
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let network = Network::Mainnet;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mine = Line::new(
        TcpStream::connect(listener.local_addr()?)?,
        Transport::new_v2_initiator(network, HandshakeSecrets::generate()?),
    );
    let theirs = Line::new(
        listener.accept()?.0,
        Transport::new_responder(network, HandshakeSecrets::generate()?),
    );
    mine.write_what_waits()?; // the key of the one who calls goes first
    let other_end = thread::spawn(move || talk(&theirs).map_err(|error| error.to_string()));
    assert_eq!(talk(&mine)?, 10_000_000);
    assert_eq!(other_end.join().map_err(|_| "a thread stopped")??, 10_000_000);
    Ok(())
}
```

Both ends say ten megabytes at the same moment here, and neither waits for the other.

## When something goes wrong

Anyone can connect to anyone, so nothing a peer sends is trusted. You get an error that says what was wrong, and you hang up:

```rust
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::Transport;

let mut transport = Transport::new_v1(Network::Mainnet);
let outcome = transport.receive_bytes(b"GET / HTTP/1.1\r\nHost: example\r\n");

assert!(outcome.events.is_empty());
println!("{}", outcome.failure.unwrap());
```

It prints:

```text
v1 message starts with [47, 45, 54, 20], expected magic [f9, be, b4, d9]
```

Those four bytes are `GET `: a browser called, and not a node. Silence is an answer too:

- a node that does not have a block often says nothing. `fetch_block` gives up after the time you chose, and says so. The connection is still good: ask for another block, or for the same one again. If the first comes late, it is not taken for the second;
- a node of another network never says hello. `call_node` gives up the same way: look at the `Network` you gave, and at the port, 8333 for the main network, 18333 for testnet3, 48333 for testnet4, 38333 for signet, 18444 for regtest.

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play fetch-block` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| ask a node for one block | [fetch-block](https://bitcoin2050.org/cookbook/p2p/fetch-block/) |
| find the nodes of a network | [find-nodes](https://bitcoin2050.org/cookbook/p2p/find-nodes/) |
| get the headers of the whole chain, and keep them | [get-headers](https://bitcoin2050.org/cookbook/p2p/get-headers/) |
| see what two nodes say to each other | [record-messages](https://bitcoin2050.org/cookbook/p2p/record-messages/) |
| test without a node | [serve-chain](https://bitcoin2050.org/cookbook/p2p/serve-chain/) |
| see each new block as it comes | [watch-blocks](https://bitcoin2050.org/cookbook/p2p/watch-blocks/) |

It is also in [archive-new-blocks](https://bitcoin2050.org/cookbook/together/archive-new-blocks/), [shop-watch](https://bitcoin2050.org/cookbook/together/shop-watch/). [Every recipe](https://bitcoin2050.org/cookbook/all/), by trade or by a word.

## Check it yourself

```sh
git clone https://github.com/bitcoin-2050/p2p
cd p2p
```

| Command | What it does |
| --- | --- |
| `cargo test` | every test, in a minute |
| `(cd fuzz && cargo +nightly fuzz run --fuzz-dir . v2_responder_receive)` | tries bytes of its own for as long as you like, once you have `cargo install cargo-fuzz` and a nightly Rust |
| `cargo bench` | the speeds of [the table](#speed) |

What the tests look at:

- An encrypted connection with `bip324`, the implementation of the `rust-bitcoin` project: each side calls the other, and reads what it sends.
- The published answers of each cryptographic part: RFC 8439, Project Wycheproof and BIP 324, and the same parts against an independent library on drawn data.
- A block asked for by its hash, from a peer that speaks both protocols, from one that only knows the older, and from one that sends another block or nothing.
- Every message cut or made to lie: what is refused is refused with its exact error, and memory follows the bytes received.
- Peers that send one byte at a time, or never read: a deadline is a deadline.

To read the code, start with `src/client.rs`, a call and a block, then `src/session.rs`, a whole connection, then `src/v2_transport`, its encryption, and `src/message`, what is said.

## Limits

It relays no transactions, and knows no node to start from: give it the address of one. Headers are checked for their work; [`bitcoin2050-consensus`](https://github.com/bitcoin-2050/consensus) checks them against the difficulty the network expects, before you take the chain of a stranger for the truth.

The ciphers and the curve of the encryption are those of RustCrypto and libsecp256k1; the arithmetic of the tag of each message is that of `fiat-crypto`, which a machine proved. The curve does not resist a quantum computer: [what to take when your words must stay secret for long](#let-two-programs-of-yours-talk).

Rust 1.89 or later, on Linux, macOS and Windows.

## License

Copyright 2026 Mounir R'Quiba. Apache License 2.0: keep the LICENSE and NOTICE files if you reuse this code.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
