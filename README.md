# Lockjaw - Advanced Windows C2 Framework (v0.2.17)

Lockjaw is a next-gen, open-source command-and-control (C2) framework designed for advanced adversary simulation and red teaming. It leverages a modern, split-language architecture—a **Rust** Teamserver for reliability and concurrency, and a **Zig** Implant for ultra-small, evasive agents.

## Features

- **Split-Language Architecture:** Rust (Teamserver) & Zig (Implant).
- **Modern Zig Migration:** Fully compatible with Zig 0.15.2 standard library.
- **Multi-Transport & Multi-Format:** Support for HTTP/DNS transports and EXE/DLL/PS1 payloads.
- **Interactive Operator CLI:** A powerful asynchronous Python TUI with **real-time notifications**, numeric interaction indices, and prefix matching.
- **Advanced Evasion (Built-in):** 
    - **"Zekko" Sleep Obfuscation:** ROP-chain based sleep using Win32 Timer Queues and RC4 image encryption to evade memory scanners.
    - **"Ghost" AMSI Bypass:** Stealthy bypass using Hardware Breakpoints (HWBP) and Vectored Exception Handling (VEH) to avoid code patching and `SetThreadContext`.
    - **Halo's Gate (Indirect Syscalls):** Advanced syscall engine that resolves SSNs via neighbor scanning to bypass user-mode hooks and origin detection.
    - **IAT-Clean:** 100% dynamic API resolution via PEB parsing and DJB2 hashing.
- **Stealth Implant:** Operates as a background process (`.Windows` subsystem), hides console windows, and bypasses SSL validation for self-signed infrastructure.

## Installation

### Prerequisites
- Rust (Cargo)
- Python 3 (with `requests` and `prompt_toolkit` libraries)
- Zig Compiler (Required for Implant building)

### Building the Teamserver
```bash
cd teamserver
cargo build --release
```

### Running the Teamserver
```bash
cd teamserver
./target/release/teamserver [OPTIONS]
```

**Available Options:**
- `--op-port <PORT>`: Port for the Operator REST API (default: `50051`).
- `--op-host <HOST>`: Host for the Operator REST API (default: `127.0.0.1`).
- `--no-listeners`: Do not start the default agent listeners.
- `--http-port <PORT>`: Port for the default HTTPS agent listener (default: `8080`).
- `--db-path <PATH>`: Path to the SQLite database (default: `lockjaw.db`).
- `--api-key <KEY>`: Static API key for operator authentication.
- `--session-key <KEY>`: Default RC4 session key (exactly 32 hex chars) used by the default listener and by operators who don't pass their own key. If omitted, a random key is generated at startup and printed in the log.

*Note: If certificate/key paths are not provided, Lockjaw will automatically generate self-signed certificates.*

*Note on session keys: there is no hardcoded fallback key. Every teamserver run gets a random key unless `--session-key` is supplied; `generate` and listener `start` use it by default, and the CLI displays it on connect. Direct `zig build` of the implant requires an explicit `-Dc2_key=<32 hex chars>` (the teamserver passes its session key automatically). Implant flow logging is off unless you build with `-Ddebug_logs=true`.*

### Using the Interactive Operator CLI
```bash
python3 client/lockjaw_cli.py --host 127.0.0.1 --port 50051 --key lockjaw_secret_key
```

**Common CLI Commands:**
- `listener`: Switch to listener management context.
- `generate <host> <port> [domain] [--protocol <http|dns>] [--name <str>] [--sleep <sec>] [--format <exe|dll|ps1>] [--key <hex>] [--staged]`: Dynamically compile a payload. `--key` overrides the teamserver's default session key.
- `agents`: List all registered agents with numeric indices and **Active/Inactive** status.
- `interact <id/index>`: Context-switch to a specific agent using its full ID, prefix, or index (e.g., `interact 1`).

**Agent Context Commands:**
- **Foundational**: `sleep <sec> [jitter]`, `pwd`, `cd <dir>`, `exit` (kill agent).
- **File Management**: `ls [dir]`, `cat <file>`, `rm <file>`, `upload <l> <r>`, `download <r> <l>`.
- **Situational Awareness**: `ps`, `whoami`, `ipconfig`, `pid`, `amsi` (enable HWBP bypass), `migrate <p> <h> <pt>` (stealthy injection), `self_destruct`.
- **Management**: `tasks`, `result <id>`, `back`.

## Project Mandates
See [GEMINI.md](./GEMINI.md) for documentation and contribution standards.
