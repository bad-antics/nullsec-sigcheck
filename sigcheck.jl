#!/usr/bin/env julia
#=
NullSec SigCheck - File Signature & Integrity Checker
======================================================
Julia security tool demonstrating:
- Multiple dispatch for type-safe operations
- Immutable structs for security data
- Optional types for safe null handling
- Pattern matching with match macros
- High-performance parallel hashing
- Algebraic data types for results

Author: bad-antics
License: MIT
=#

using SHA
using Dates
using Printf
using Base.Threads

const VERSION = "1.0.0"

# =============================================================================
# Type Definitions (Immutable by Default)
# =============================================================================

"""Severity levels for findings"""
@enum Severity begin
    Critical = 1
    High = 2
    Medium = 3
    Low = 4
    Info = 5
end

"""Result type for safe error handling"""
struct Result{T}
    value::Union{T, Nothing}
    error::Union{String, Nothing}
    
    Result{T}(value::T) where T = new{T}(value, nothing)
    Result{T}(::Nothing, error::String) where T = new{T}(nothing, error)
end

isok(r::Result) = r.value !== nothing
iserror(r::Result) = r.error !== nothing
unwrap(r::Result) = r.value
unwrap_or(r::Result{T}, default::T) where T = isok(r) ? r.value : default

"""File signature definition"""
struct Signature
    magic::Vector{UInt8}
    offset::Int
    description::String
    category::String
    severity::Severity
end

"""Analysis result for a file"""
struct FileAnalysis
    path::String
    size::Int64
    md5::String
    sha1::String
    sha256::String
    file_type::Union{String, Nothing}
    category::Union{String, Nothing}
    severity::Severity
    findings::Vector{String}
    timestamp::DateTime
end

"""Integrity check result"""
struct IntegrityResult
    path::String
    expected_hash::String
    actual_hash::String
    algorithm::String
    matches::Bool
end

# =============================================================================
# File Signatures Database
# =============================================================================

const SIGNATURES = [
    # Executables
    Signature(UInt8[0x7F, 0x45, 0x4C, 0x46], 0, "ELF executable", "executable", Medium),
    Signature(UInt8[0x4D, 0x5A], 0, "Windows PE executable", "executable", Medium),
    Signature(UInt8[0xCA, 0xFE, 0xBA, 0xBE], 0, "Java class file", "executable", Low),
    Signature(UInt8[0xCF, 0xFA, 0xED, 0xFE], 0, "Mach-O executable", "executable", Medium),
    Signature(UInt8[0xFE, 0xED, 0xFA, 0xCE], 0, "Mach-O executable (32-bit)", "executable", Medium),
    Signature(UInt8[0xFE, 0xED, 0xFA, 0xCF], 0, "Mach-O executable (64-bit)", "executable", Medium),
    
    # Scripts (potentially dangerous)
    Signature(UInt8[0x23, 0x21], 0, "Shell script (shebang)", "script", Low),
    Signature(Vector{UInt8}("<?php"), 0, "PHP script", "script", Medium),
    Signature(Vector{UInt8}("<%"), 0, "ASP/JSP script", "script", Medium),
    
    # Archives
    Signature(UInt8[0x50, 0x4B, 0x03, 0x04], 0, "ZIP archive", "archive", Low),
    Signature(UInt8[0x52, 0x61, 0x72, 0x21], 0, "RAR archive", "archive", Low),
    Signature(UInt8[0x1F, 0x8B, 0x08], 0, "GZIP compressed", "archive", Low),
    Signature(UInt8[0x42, 0x5A, 0x68], 0, "BZIP2 compressed", "archive", Low),
    Signature(UInt8[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00], 0, "XZ compressed", "archive", Low),
    Signature(UInt8[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], 0, "7-Zip archive", "archive", Low),
    
    # Documents
    Signature(UInt8[0x25, 0x50, 0x44, 0x46], 0, "PDF document", "document", Low),
    Signature(UInt8[0xD0, 0xCF, 0x11, 0xE0], 0, "Microsoft Office (OLE)", "document", Medium),
    Signature(UInt8[0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x06, 0x00], 0, "Office Open XML", "document", Low),
    
    # Media
    Signature(UInt8[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A], 0, "PNG image", "media", Info),
    Signature(UInt8[0xFF, 0xD8, 0xFF], 0, "JPEG image", "media", Info),
    Signature(UInt8[0x47, 0x49, 0x46, 0x38], 0, "GIF image", "media", Info),
    Signature(UInt8[0x52, 0x49, 0x46, 0x46], 0, "RIFF (AVI/WAV)", "media", Info),
    Signature(UInt8[0x49, 0x44, 0x33], 0, "MP3 audio", "media", Info),
    
    # Dangerous/Suspicious
    Signature(UInt8[0x4D, 0x5A, 0x90, 0x00], 0, "Windows executable (PE)", "malware_common", High),
    Signature(Vector{UInt8}("TVqQ"), 0, "Base64 encoded PE", "obfuscated", Critical),
    Signature(Vector{UInt8}("powershell"), 0, "PowerShell reference", "script", High),
    Signature(Vector{UInt8}("Invoke-"), 0, "PowerShell cmdlet", "script", High),
    
    # Crypto
    Signature(UInt8[0x00, 0x00, 0x00, 0x00, 0x62, 0x31, 0x05, 0x00], 0, "Bitcoin wallet.dat", "crypto", High),
    Signature(Vector{UInt8}("-----BEGIN"), 0, "PEM encoded data", "crypto", Medium),
    Signature(Vector{UInt8}("-----BEGIN RSA PRIVATE"), 0, "RSA private key", "crypto", Critical),
    Signature(Vector{UInt8}("-----BEGIN OPENSSH PRIVATE"), 0, "OpenSSH private key", "crypto", Critical),
    Signature(Vector{UInt8}("-----BEGIN PGP PRIVATE"), 0, "PGP private key", "crypto", Critical),
]

# Known malware hashes (example set)
const MALWARE_HASHES = Dict{String, String}(
    "44d88612fea8a8f36de82e1278abb02f" => "EICAR test file",
    "3395856ce81f2b7382dee72602f798b6" => "EICAR test (variant)",
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" => "EICAR (SHA256)",
)

# =============================================================================
# Hash Functions
# =============================================================================

"""Calculate MD5 hash of file"""
function md5_file(path::String)::Result{String}
    try
        data = read(path)
        hash = bytes2hex(md5(data))
        return Result{String}(hash)
    catch e
        return Result{String}(nothing, "Failed to hash: $(e)")
    end
end

"""Calculate SHA1 hash of file"""
function sha1_file(path::String)::Result{String}
    try
        data = read(path)
        hash = bytes2hex(sha1(data))
        return Result{String}(hash)
    catch e
        return Result{String}(nothing, "Failed to hash: $(e)")
    end
end

"""Calculate SHA256 hash of file"""
function sha256_file(path::String)::Result{String}
    try
        data = read(path)
        hash = bytes2hex(sha256(data))
        return Result{String}(hash)
    catch e
        return Result{String}(nothing, "Failed to hash: $(e)")
    end
end

"""Calculate all hashes in parallel"""
function hash_file_parallel(path::String)::Tuple{String, String, String}
    md5_result = Ref{String}("")
    sha1_result = Ref{String}("")
    sha256_result = Ref{String}("")
    
    @sync begin
        Threads.@spawn md5_result[] = unwrap_or(md5_file(path), "error")
        Threads.@spawn sha1_result[] = unwrap_or(sha1_file(path), "error")
        Threads.@spawn sha256_result[] = unwrap_or(sha256_file(path), "error")
    end
    
    return (md5_result[], sha1_result[], sha256_result[])
end

# =============================================================================
# Signature Detection
# =============================================================================

"""Read first N bytes of file"""
function read_header(path::String, n::Int=512)::Result{Vector{UInt8}}
    try
        open(path, "r") do io
            data = Vector{UInt8}(undef, min(n, filesize(path)))
            readbytes!(io, data)
            return Result{Vector{UInt8}}(data)
        end
    catch e
        return Result{Vector{UInt8}}(nothing, "Failed to read: $(e)")
    end
end

"""Check if data matches signature at offset"""
function matches_signature(data::Vector{UInt8}, sig::Signature)::Bool
    start_idx = sig.offset + 1  # Julia is 1-indexed
    end_idx = start_idx + length(sig.magic) - 1
    
    if end_idx > length(data)
        return false
    end
    
    return data[start_idx:end_idx] == sig.magic
end

"""Detect file type from signatures"""
function detect_file_type(path::String)::Result{Tuple{Signature, Severity}}
    header_result = read_header(path)
    if iserror(header_result)
        return Result{Tuple{Signature, Severity}}(nothing, header_result.error)
    end
    
    header = unwrap(header_result)
    
    for sig in SIGNATURES
        if matches_signature(header, sig)
            return Result{Tuple{Signature, Severity}}((sig, sig.severity))
        end
    end
    
    # Unknown type
    unknown_sig = Signature(UInt8[], 0, "Unknown", "unknown", Info)
    return Result{Tuple{Signature, Severity}}((unknown_sig, Info))
end

# =============================================================================
# File Analysis
# =============================================================================

"""Analyze a single file"""
function analyze_file(path::String)::Result{FileAnalysis}
    if !isfile(path)
        return Result{FileAnalysis}(nothing, "Not a file: $path")
    end
    
    findings = String[]
    severity = Info
    
    # Get file info
    file_size = filesize(path)
    
    # Calculate hashes
    md5_hash, sha1_hash, sha256_hash = hash_file_parallel(path)
    
    # Check against known malware
    if haskey(MALWARE_HASHES, md5_hash)
        push!(findings, "MALWARE: $(MALWARE_HASHES[md5_hash])")
        severity = Critical
    end
    if haskey(MALWARE_HASHES, sha256_hash)
        push!(findings, "MALWARE: $(MALWARE_HASHES[sha256_hash])")
        severity = Critical
    end
    
    # Detect file type
    type_result = detect_file_type(path)
    file_type = nothing
    category = nothing
    
    if isok(type_result)
        sig, sig_severity = unwrap(type_result)
        file_type = sig.description
        category = sig.category
        
        # Update severity if signature is more severe
        if Int(sig_severity) < Int(severity)
            severity = sig_severity
        end
        
        # Add findings based on category
        if sig.category == "crypto" && occursin("PRIVATE", sig.description)
            push!(findings, "Private key detected - potential credential exposure")
        elseif sig.category == "executable"
            push!(findings, "Executable file - verify source")
        elseif sig.category == "obfuscated"
            push!(findings, "Potentially obfuscated content")
        end
    end
    
    # Check for suspicious file characteristics
    if file_size == 0
        push!(findings, "Empty file")
    elseif file_size > 100_000_000  # 100MB
        push!(findings, "Large file (>100MB)")
    end
    
    # Check file permissions (Unix)
    @static if Sys.isunix()
        mode = filemode(path)
        if mode & 0o4000 != 0
            push!(findings, "SUID bit set")
            severity = min(severity, High)
        end
        if mode & 0o2000 != 0
            push!(findings, "SGID bit set")
            severity = min(severity, High)
        end
        if mode & 0o0002 != 0
            push!(findings, "World writable")
            severity = min(severity, Medium)
        end
    end
    
    analysis = FileAnalysis(
        path,
        file_size,
        md5_hash,
        sha1_hash,
        sha256_hash,
        file_type,
        category,
        severity,
        findings,
        now()
    )
    
    return Result{FileAnalysis}(analysis)
end

"""Analyze directory recursively"""
function analyze_directory(dir::String; max_files::Int=1000)::Vector{FileAnalysis}
    results = FileAnalysis[]
    count = Ref(0)
    
    for (root, dirs, files) in walkdir(dir)
        for file in files
            if count[] >= max_files
                break
            end
            
            path = joinpath(root, file)
            result = analyze_file(path)
            if isok(result)
                push!(results, unwrap(result))
                count[] += 1
            end
        end
        
        if count[] >= max_files
            break
        end
    end
    
    # Sort by severity
    sort!(results, by = r -> Int(r.severity))
    
    return results
end

# =============================================================================
# Integrity Checking
# =============================================================================

"""Verify file against expected hash"""
function verify_hash(path::String, expected::String, algorithm::String="sha256")::Result{IntegrityResult}
    actual = if algorithm == "md5"
        md5_file(path)
    elseif algorithm == "sha1"
        sha1_file(path)
    else
        sha256_file(path)
    end
    
    if iserror(actual)
        return Result{IntegrityResult}(nothing, actual.error)
    end
    
    actual_hash = unwrap(actual)
    matches = lowercase(actual_hash) == lowercase(expected)
    
    return Result{IntegrityResult}(IntegrityResult(
        path,
        expected,
        actual_hash,
        algorithm,
        matches
    ))
end

"""Verify files from hash file (format: hash  filename)"""
function verify_hashfile(hashfile::String)::Vector{IntegrityResult}
    results = IntegrityResult[]
    
    if !isfile(hashfile)
        return results
    end
    
    basedir = dirname(hashfile)
    
    for line in eachline(hashfile)
        line = strip(line)
        if isempty(line) || startswith(line, "#")
            continue
        end
        
        parts = split(line, r"\s+", limit=2)
        if length(parts) < 2
            continue
        end
        
        hash = parts[1]
        filename = parts[2]
        
        # Detect algorithm from hash length
        algorithm = if length(hash) == 32
            "md5"
        elseif length(hash) == 40
            "sha1"
        else
            "sha256"
        end
        
        path = joinpath(basedir, filename)
        result = verify_hash(path, hash, algorithm)
        if isok(result)
            push!(results, unwrap(result))
        end
    end
    
    return results
end

# =============================================================================
# Output Formatting
# =============================================================================

const COLORS = Dict(
    :reset => "\e[0m",
    :red => "\e[31m",
    :bright_red => "\e[91m",
    :green => "\e[32m",
    :yellow => "\e[33m",
    :cyan => "\e[36m",
    :gray => "\e[90m",
    :bold => "\e[1m"
)

severity_color(s::Severity) = if s == Critical
    COLORS[:bright_red]
elseif s == High
    COLORS[:red]
elseif s == Medium
    COLORS[:yellow]
elseif s == Low
    COLORS[:cyan]
else
    COLORS[:green]
end

function print_banner()
    println("""
    
╔══════════════════════════════════════════════════════════════════╗
║          NullSec SigCheck - File Signature Checker               ║
╚══════════════════════════════════════════════════════════════════╝
    """)
end

function print_analysis(a::FileAnalysis)
    c = severity_color(a.severity)
    r = COLORS[:reset]
    
    println("$(c)[$(uppercase(string(a.severity)))]$(r) $(a.path)")
    println("  Type: $(something(a.file_type, "unknown"))")
    println("  Size: $(a.size) bytes")
    println("  $(COLORS[:gray])MD5:    $(a.md5)$(r)")
    println("  $(COLORS[:gray])SHA1:   $(a.sha1)$(r)")
    println("  $(COLORS[:gray])SHA256: $(a.sha256)$(r)")
    
    if !isempty(a.findings)
        println("  Findings:")
        for f in a.findings
            println("    • $f")
        end
    end
    println()
end

function print_integrity(result::IntegrityResult)
    if result.matches
        println("$(COLORS[:green])✓$(COLORS[:reset]) $(result.path)")
    else
        println("$(COLORS[:red])✗$(COLORS[:reset]) $(result.path)")
        println("  Expected: $(result.expected_hash)")
        println("  Actual:   $(result.actual_hash)")
    end
end

function print_summary(results::Vector{FileAnalysis})
    counts = Dict(s => 0 for s in instances(Severity))
    for r in results
        counts[r.severity] += 1
    end
    
    println(repeat("─", 70))
    println("""
    
SUMMARY
  Files analyzed:  $(length(results))
  
  $(COLORS[:bright_red])Critical:$(COLORS[:reset])  $(counts[Critical])
  $(COLORS[:red])High:$(COLORS[:reset])      $(counts[High])
  $(COLORS[:yellow])Medium:$(COLORS[:reset])    $(counts[Medium])
  $(COLORS[:cyan])Low:$(COLORS[:reset])       $(counts[Low])
  $(COLORS[:green])Info:$(COLORS[:reset])      $(counts[Info])
    """)
end

function print_json(results::Vector{FileAnalysis})
    println("{")
    println("  \"results\": [")
    for (i, r) in enumerate(results)
        comma = i < length(results) ? "," : ""
        println("""    {"path":"$(r.path)","type":"$(something(r.file_type, "unknown"))","severity":"$(r.severity)","md5":"$(r.md5)"}$comma""")
    end
    println("  ]")
    println("}")
end

# =============================================================================
# CLI
# =============================================================================

function print_help()
    println("""
    
╔══════════════════════════════════════════════════════════════════╗
║          NullSec SigCheck - File Signature Checker               ║
╚══════════════════════════════════════════════════════════════════╝

USAGE:
    sigcheck [OPTIONS] <PATH>

OPTIONS:
    -h, --help          Show this help
    -r, --recursive     Scan directory recursively
    -j, --json          Output as JSON
    -v, --verify FILE   Verify against hash file
    --hash HASH         Verify single file against hash

EXAMPLES:
    sigcheck file.exe                    Analyze single file
    sigcheck -r /path/to/dir             Scan directory
    sigcheck -v checksums.sha256         Verify hash file
    sigcheck --hash abc123... file.bin   Verify against hash
    sigcheck -j suspicious/              JSON output

    """)
end

function main(args::Vector{String})
    if isempty(args) || "-h" in args || "--help" in args
        print_help()
        return 0
    end
    
    recursive = "-r" in args || "--recursive" in args
    json_output = "-j" in args || "--json" in args
    
    # Filter out flags
    paths = filter(a -> !startswith(a, "-"), args)
    
    # Handle verify mode
    verify_idx = findfirst(a -> a in ["-v", "--verify"], args)
    if verify_idx !== nothing && verify_idx < length(args)
        hashfile = args[verify_idx + 1]
        results = verify_hashfile(hashfile)
        
        for r in results
            print_integrity(r)
        end
        
        failures = count(r -> !r.matches, results)
        return failures > 0 ? 1 : 0
    end
    
    # Handle single hash verify
    hash_idx = findfirst(a -> a == "--hash", args)
    if hash_idx !== nothing && hash_idx + 1 < length(args)
        expected_hash = args[hash_idx + 1]
        file_path = paths[end]
        
        result = verify_hash(file_path, expected_hash)
        if isok(result)
            print_integrity(unwrap(result))
            return unwrap(result).matches ? 0 : 1
        else
            println("Error: $(result.error)")
            return 1
        end
    end
    
    # Normal analysis mode
    if isempty(paths)
        println("Error: No path specified")
        return 1
    end
    
    path = paths[1]
    
    if !json_output
        print_banner()
    end
    
    results = if isdir(path) && recursive
        analyze_directory(path)
    elseif isdir(path)
        # Just analyze files in top level
        analyses = FileAnalysis[]
        for f in readdir(path)
            fp = joinpath(path, f)
            if isfile(fp)
                r = analyze_file(fp)
                isok(r) && push!(analyses, unwrap(r))
            end
        end
        sort!(analyses, by = a -> Int(a.severity))
        analyses
    else
        r = analyze_file(path)
        isok(r) ? [unwrap(r)] : FileAnalysis[]
    end
    
    if json_output
        print_json(results)
    else
        for r in results
            print_analysis(r)
        end
        print_summary(results)
    end
    
    # Exit with error if critical findings
    has_critical = any(r -> r.severity == Critical, results)
    return has_critical ? 2 : 0
end

# Entry point
if abspath(PROGRAM_FILE) == @__FILE__
    exit(main(ARGS))
end
