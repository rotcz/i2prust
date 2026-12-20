# Developer tools

Utility scripts kept in the repository for Windows builds, reseed verification,
and SSU2 golden-vector generation:

| Script | Purpose |
|---|---|
| `cargo-vs.ps1` | Loads MSVC `vcvars64.bat` and invokes `cargo` on Windows (`-Task build\|test\|check\|clippy\|run`). |
| `su3_check.py` | Inspects and validates `.su3` reseed bundle headers and signatures. |
| `gen_ssu2_vectors.py` | Generates SSU2 wire-primitive golden test vectors. |
| `gen_ssu2_handshake_vectors.py` | Generates SSU2 handshake golden test vectors. |
| `gen_ssu2_data_vectors.py` | Generates SSU2 data-phase golden test vectors. |
