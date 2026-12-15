# Changelog

## 26.2.0-a

- Unit H1: the transfer engine. `send` and `recv` over QUIC (several chunk streams pulling from one queue, zero-copy frames), pinned mutual TLS (`tls`), the resume journal and its parser with a fuzz target (`journal`), the `Resume` (8) and `Finished` (9) frames, deterministic sender walk (`plan`), destination naming that never overwrites (`names`), a blocking `Node` front (`node`). Tests: round trips, kills and link drops at random points followed by resume, a restarted sender, damaged parts and journals, pinning refusals, cancel.

- Initial version (Disk Atlas Y5, unit H0): wire frames, the paged manifest and its builder, path validation and per-receiver name classification, chunk maths, the design note (`DESIGN.md`) and a fuzz target for the parsers. The transfer engine, discovery and pairing are not here yet.
