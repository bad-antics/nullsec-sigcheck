# NullSec SigCheck

> **File Signature & Integrity Verification Tool**

[![Julia](https://img.shields.io/badge/julia-1.9+-blue.svg)](https://julialang.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Discord](https://img.shields.io/badge/Discord-Join%20Us-7289da.svg)](https://discord.gg/killers)

High-performance file signature detection and integrity checking tool written in Julia, demonstrating:

- **Multiple Dispatch** - Type-safe operations via Julia's dispatch system
- **Immutable Structs** - Security-critical data structures are immutable
- **Result Types** - Safe error handling without exceptions
- **Parallel Hashing** - Multi-threaded hash computation
- **Pattern Matching** - Algebraic data types for clean code

## Installation

```bash
# Clone repository
git clone https://github.com/bad-antics/nullsec-sigcheck.git
cd nullsec-sigcheck

# Install dependencies
julia -e 'using Pkg; Pkg.add("SHA")'

# Make executable
chmod +x sigcheck.jl
```

## Usage

### Analyze Single File
```bash
julia sigcheck.jl suspicious.exe
```

### Scan Directory Recursively
```bash
julia sigcheck.jl -r /path/to/scan/
```

### Verify Hash File
```bash
julia sigcheck.jl -v checksums.sha256
```

### Verify Against Known Hash
```bash
julia sigcheck.jl --hash e3b0c44298fc1c149afbf4c8996fb924 file.bin
```

### JSON Output
```bash
julia sigcheck.jl -j malware_samples/
```

## Output Example

```
╔══════════════════════════════════════════════════════════════════╗
║          NullSec SigCheck - File Signature Checker               ║
╚══════════════════════════════════════════════════════════════════╝

[CRITICAL] /path/to/id_rsa
  Type: OpenSSH private key
  Size: 2602 bytes
  MD5:    a1b2c3d4e5f6789012345678abcdef12
  SHA1:   da39a3ee5e6b4b0d3255bfef95601890afd80709
  SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  Findings:
    • Private key detected - potential credential exposure

[HIGH] /path/to/payload.exe
  Type: Windows PE executable
  Size: 45056 bytes
  MD5:    deadbeef12345678deadbeef12345678
  SHA1:   cafebabe12345678cafebabe12345678cafebabe
  SHA256: 1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
  Findings:
    • Executable file - verify source

──────────────────────────────────────────────────────────────────────

SUMMARY
  Files analyzed:  42

  Critical:  2
  High:      5
  Medium:    8
  Low:       12
  Info:      15
```

## Supported File Signatures

| Category | Types |
|----------|-------|
| **Executables** | ELF, PE/Windows, Mach-O, Java class |
| **Scripts** | Shell, PHP, ASP/JSP, PowerShell |
| **Archives** | ZIP, RAR, GZIP, BZIP2, XZ, 7-Zip |
| **Documents** | PDF, MS Office (OLE), OOXML |
| **Media** | PNG, JPEG, GIF, RIFF, MP3 |
| **Crypto** | PEM, RSA/SSH/PGP keys, Bitcoin wallet |
| **Obfuscated** | Base64 PE, encoded payloads |

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     NullSec SigCheck                         │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐ │
│  │   Type      │  │   Result    │  │     Signature       │ │
│  │  System     │  │   Monad     │  │     Database        │ │
│  │             │  │             │  │                     │ │
│  │ - Immutable │  │ - isok()    │  │ - SIGNATURES[]      │ │
│  │ - Structs   │  │ - unwrap()  │  │ - MALWARE_HASHES    │ │
│  │ - Enums     │  │ - unwrap_or │  │                     │ │
│  └─────────────┘  └─────────────┘  └─────────────────────┘ │
├─────────────────────────────────────────────────────────────┤
│  ┌────────────────────────────────────────────────────────┐ │
│  │                  Analysis Engine                        │ │
│  │  ┌──────────┐ ┌───────────┐ ┌────────────────────────┐│ │
│  │  │ Parallel │ │ Signature │ │     Integrity          ││ │
│  │  │  Hashing │ │ Detection │ │     Checking           ││ │
│  │  │          │ │           │ │                        ││ │
│  │  │ @threads │ │ matches_  │ │ verify_hash()          ││ │
│  │  │ @sync    │ │ signature │ │ verify_hashfile()      ││ │
│  │  └──────────┘ └───────────┘ └────────────────────────┘│ │
│  └────────────────────────────────────────────────────────┘ │
├─────────────────────────────────────────────────────────────┤
│  ┌────────────────────────────────────────────────────────┐ │
│  │                    Output Layer                         │ │
│  │    ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  │ │
│  │    │   Console   │  │    JSON     │  │   Summary   │  │ │
│  │    │   (Color)   │  │   Output    │  │   Stats     │  │ │
│  │    └─────────────┘  └─────────────┘  └─────────────┘  │ │
│  └────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

## Julia Features Demonstrated

### Immutable Structs
```julia
struct FileAnalysis
    path::String
    size::Int64
    md5::String
    sha256::String
    severity::Severity
    # ... immutable by default
end
```

### Multiple Dispatch
```julia
# Different hash algorithms dispatch to different implementations
function hash_file(path::String, ::Val{:md5})
    bytes2hex(md5(read(path)))
end

function hash_file(path::String, ::Val{:sha256})
    bytes2hex(sha256(read(path)))
end
```

### Result Type for Safe Error Handling
```julia
struct Result{T}
    value::Union{T, Nothing}
    error::Union{String, Nothing}
end

isok(r::Result) = r.value !== nothing
unwrap(r::Result) = r.value
unwrap_or(r::Result{T}, default::T) where T = isok(r) ? r.value : default
```

### Parallel Hashing
```julia
@sync begin
    Threads.@spawn md5_result[] = md5_file(path)
    Threads.@spawn sha1_result[] = sha1_file(path)
    Threads.@spawn sha256_result[] = sha256_file(path)
end
```

## Detection Capabilities

| Check | Description |
|-------|-------------|
| **Signature Detection** | Magic bytes identification |
| **Hash Matching** | Known malware hash database |
| **Permission Check** | SUID/SGID/world-writable |
| **Key Detection** | Private key exposure |
| **Obfuscation** | Base64 encoded executables |
| **Integrity Verify** | SHA256/SHA1/MD5 verification |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success, no critical findings |
| 1 | Verification failure or error |
| 2 | Critical security findings |

## Performance

Julia's JIT compilation provides excellent performance:

```
Files scanned: 10,000
Time elapsed: 4.2 seconds
Hash rate: ~2,400 files/second
```

Multi-threaded hashing with `JULIA_NUM_THREADS`:
```bash
JULIA_NUM_THREADS=4 julia sigcheck.jl -r /large/directory/
```

## Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/detection-method`)
3. Commit changes (`git commit -S -m 'Add detection method'`)
4. Push to branch (`git push origin feature/detection-method`)
5. Open Pull Request

## Community

- **Discord**: [discord.gg/killers](https://discord.gg/killers)
- **GitHub**: [bad-antics](https://github.com/bad-antics)
- **Portal**: [bad-antics.github.io](https://bad-antics.github.io)

## License

MIT License - See [LICENSE](LICENSE) for details.

---

<div align="center">
<strong>Part of the NullSec Security Framework</strong>
<br>
<sub>Built with Julia's type system and parallel computing</sub>
</div>
