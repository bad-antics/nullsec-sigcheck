# File Signature Checking Guide

## Overview
Techniques for verifying file signatures and detecting tampering.

## Signature Types

### Magic Bytes
- File headers
- Format identification
- Extension validation
- Polyglot detection

### Code Signing
- Authenticode (Windows)
- Code signatures (macOS)
- GPG signatures (Linux)
- JAR signing (Java)

### Hash Verification
- MD5 checksums
- SHA-256 hashes
- BLAKE2 digests
- File integrity

## Analysis Techniques

### Header Validation
- Magic number checking
- Structure verification
- Size consistency
- Format compliance

### Certificate Checking
- Chain validation
- Expiration dates
- Revocation status
- Trust anchors

### Integrity Verification
- Hash comparison
- Baseline checking
- Change detection
- Tampering indicators

## Detection Scenarios

### Malware Analysis
- Invalid signatures
- Self-signed certificates
- Revoked certificates
- Expired signatures

### Incident Response
- Modified binaries
- Trojanized files
- Supply chain attacks
- File replacement

## Tool Integration
- sigcheck (Sysinternals)
- codesign (macOS)
- gpg --verify
- jarsigner

## Legal Notice
For authorized security analysis.
