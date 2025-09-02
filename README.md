# Cryptography- CAST-384 Cryptography 

This repository contains my implementation of CAST-384, an extended Feistel-based block cipher derived from CAST-256, as part of the COMP3077 Cryptography coursework (2024–2025).

## Overview

- CAST-384 is an experimental block cipher with:
- 192-bit block size (split into six 32-bit words)
- 384-bit key size
- 12 hexads (rounds), each with six F-functions (F1–F6)
- Custom key schedule based on dodecad mixing
- CTR (Counter) mode of operation for stream-like encryption/decryption

This project builds upon the CAST design by Adams and Tavares, but extends it into a new variant not previously published.
 
 ## Features

- Implementation of all F-functions (F1–F6)
- S-Boxes (S1–S4) integrated into round functions
- Full key schedule with masking and rotation keys
- Encryption and decryption of 192-bit blocks
- CTR mode for stream encryption/decryption
- Full JUnit test suite for validation

## Repository Structure

├── src/
│   ├── main/java/
│   │   ├── CAST384.java          # Main CAST-384 cipher implementation
│   │   ├── CTRMode.java          # Counter mode wrapper
│   │   ├── CASTKeySet.java       # Helper class for key management
│   │   ├── HexUtils.java         # Utility functions
│   │   └── Main.java             # Example runner
│   └── test/java/
│       ├── InitTests.java        # Tests for key schedule setup
│       ├── HexadTests.java       # Tests for F-functions and hexads
│       ├── EncryptTests.java     # Encryption/decryption tests
│       └── CTRTests.java         # Counter mode tests
└── README.md
