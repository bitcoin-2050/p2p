# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.0

First version. Speaks the language that Bitcoin nodes speak to each other, so that a program of yours can call them, get blocks and headers, and answer the calls of others.

### Calling a node

- Call a node and say hello, encrypted first, then in the older protocol when the node only knows that one: `call_node`.
- Say who you are, what you offer and how high your chain is: `LocalNode`, `UserAgent`, `ServiceFlags`.
- Fetch a block by its hash, checked with all its transactions and their witnesses: `fetch_block`.
- Wait for the blocks that the node announces: `wait_for_blocks`.
- Ask whether the node is still there, and how long its answer took: `ping`.
- Ask for the addresses of other nodes: `ask_for_addresses`, `GossipedAddress`.
- Read what the node said of itself, its software, its height and its services: `PeerConnection::peer_version`, `VersionMessage`.

### Headers and blocks

- Get the headers of the whole chain, then only the new ones, and learn when another branch took over: `sync_headers`, `HeaderSyncReport`.
- Keep a chain of headers, each checked for its place, its proof of work and its time: `HeaderChain`.
- Limit how many headers a chain may hold, whatever a peer sends: `HeaderBudget`.
- Find a header by height or by hash, and weigh a branch against yours: `header_at`, `height_of`, `branch_for`, `work_above`.
- Download many blocks of the chain in order: `download_blocks`.
- Check a block that you already have against its header: `check_block_matches_its_header`.
- Check the proof of work of a header, and read its target: `check_proof_of_work`, `Target`.
- Hash many headers at once and keep each hash beside its header: `HashedHeader`.
- Share the same headers and the same index of heights between several chains or threads: `ChunkedHeaders`, `SharedBlockHeights`.
- Find a number by the hash of a block in a small table: `BlockHashIndex`.

### Networks

- Speak on the main network, testnet3, testnet4, signet or regtest: `Network`.
- Speak on a network of your own, with its first block and its magic bytes: `Network::Own`, `OwnNetwork`.

### Connections

- Open a connection yourself, encrypted or not: `PeerConnection::connect`, `ConnectionSettings`, `TransportKind`.
- Answer the calls of others, encrypted or not: `PeerConnection::accept`, `complete_handshake`, `Role`.
- Send and receive messages, answer the routine ones, and see those that were thrown away: `send`, `receive`, `answer_routine_message`, `dropped_messages`.
- Stay connected for a time, each `ping` answered and the other messages only counted: `stay_connected_for`.
- Set a deadline for all reads and writes: `PeerConnection::set_deadline`.
- Close a connection politely, or at once from another thread: `shutdown`, `closer`, `ConnectionCloser`.
- Carry messages of your own under a name that you choose: `send_frame`, `MessageFrame`, `CommandName`.
- Compare the identifier of an encrypted connection on both sides, to know that nobody stands between: `session_id`, `SessionId`.

### Without a socket

- Drive a connection over sockets of your own, `async` or not: `Transport` takes the bytes received and gives the messages in them.
- Know of a block from the first bytes of its announcement: `Transport::block_header_ahead`.
- Use one protocol alone, the encrypted one of BIP324 or the older one in clear: `V2Transport`, `V1Transport`.
- Hide how much you say among packets that the other end ignores: `V2Transport::queue_decoy`.

### Messages

- Decode and encode the messages of nodes, and keep as it came one that the crate does not know: `NetworkMessage`, `MessageKind`.
- Read and write lists of addresses, those of Tor, I2P and CJDNS too: `AddressMessage`, `NetworkAddress`, `AddressEncoding`.
- Ask for what you name by its hash, and for the headers after those that you have: `InventoryList`, `GetHeadersMessage`, `BlockLocator`.

### Limits

- It relays no transactions, and knows no node to start from: give it the address of one.
- It does not check that the difficulty of a header is the one the network expects, nor its time against a clock.
- The encryption of BIP324 does not resist a quantum computer, and a node that does not know it is spoken to in clear: `call_node`.
- One message holds 4,000,000 bytes at most: `MAX_MESSAGE_PAYLOAD_BYTES`.
- A C compiler has to be there to build it.
- Rust 1.89 or later, on Linux, macOS and Windows, without `unsafe` code.
