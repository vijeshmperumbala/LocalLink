# LocalLink — Complete Security Architecture Plan

> **Platform:** LocalLink LAN/WAN Corporate Communication System  
> **Protocol:** LL-SEC v1.0 (LocalLink Secure Encrypted Communication)  
> **License:** Proprietary — All encryption designs are original to LocalLink  
> **Version:** 1.0 | **Date:** 2026-02-24  
> **Inspired by concepts from:** Open standards (RFC 7748, RFC 8446, RFC 5764, NIST FIPS 197)

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Threat Model](#threat-model)
3. [LL-SEC Protocol Overview](#ll-sec-protocol-overview)
4. [Layer 1 — Transport Security](#layer-1--transport-security)
   - [4.1 TLS 1.3 WebSocket Baseline](#41-tls-13-websocket-baseline)
   - [4.2 LL-Handshake (Session Bootstrap)](#42-ll-handshake-session-bootstrap)
5. [Layer 2 — Message Encryption (LL-MSG)](#layer-2--message-encryption-ll-msg)
   - [5.1 Key Derivation Flow (LL-KDF)](#51-key-derivation-flow-ll-kdf)
   - [5.2 Message Envelope Format](#52-message-envelope-format)
   - [5.3 Integrity Verification Chain](#53-integrity-verification-chain)
6. [Layer 3 — End-to-End Encryption (LL-VAULT)](#layer-3--end-to-end-encryption-ll-vault)
   - [6.1 LL-VAULT Key Agreement](#61-ll-vault-key-agreement)
   - [6.2 Sealed Message Construction](#62-sealed-message-construction)
   - [6.3 Forward Key Evolution (FKE)](#63-forward-key-evolution-fke)
7. [Layer 4 — Call Encryption (LL-STREAM)](#layer-4--call-encryption-ll-stream)
   - [7.1 Call Session Setup](#71-call-session-setup)
   - [7.2 Media Encryption Pipeline](#72-media-encryption-pipeline)
   - [7.3 Trust Confirmation (LL-BADGE)](#73-trust-confirmation-ll-badge)
8. [Burn-After-Read Messages (LL-FLARE)](#burn-after-read-messages-ll-flare)
9. [Encrypted Local Vault (LL-LOCKER)](#encrypted-local-vault-ll-locker)
10. [File Transfer Security (LL-CARGO)](#file-transfer-security-ll-cargo)
11. [Authentication & Identity (LL-PASSPORT)](#authentication--identity-ll-passport)
12. [Access Control & Permissions (LL-GATE)](#access-control--permissions-ll-gate)
13. [Audit & Compliance (LL-LEDGER)](#audit--compliance-ll-ledger)
14. [Database Encryption at Rest (LL-VAULT-DB)](#database-encryption-at-rest-ll-vault-db)
15. [Anti-Intrusion & Defence](#anti-intrusion--defence)
16. [Implementation Roadmap](#implementation-roadmap)
17. [Cryptographic Dependency Stack](#cryptographic-dependency-stack)
18. [Security Priority Matrix](#security-priority-matrix)

---

## Executive Summary

LocalLink is a **self-hosted, LAN/WAN-first** corporate communication platform. Unlike cloud-based services, all data stays within the organisation's own network boundary. This creates a unique security posture:

- **No external cloud exposure** — significantly reduces the public internet attack surface
- **Insider threat is the dominant risk** — network admins, rogue devices, physical access
- **Full protocol ownership** — we design and control every encryption layer

The **LL-SEC protocol stack** is LocalLink's proprietary, layered encryption architecture. It does not copy or incorporate any third-party protocol implementation. All cryptographic primitives are drawn from well-established, publicly standardised algorithms (ECDH via RFC 7748, AEAD via NIST SP 800-38D, HKDF via RFC 5869) but composed in an original construction unique to LocalLink.

```
┌────────────────────────────────────────────────────────────────────┐
│                     LL-SEC Protocol Stack                          │
├──────────────────┬─────────────────────┬───────────────────────────┤
│  LAYER 4         │  LAYER 3            │  LAYER 2                  │
│  LL-STREAM       │  LL-VAULT           │  LL-MSG                   │
│  (Call media     │  (End-to-End        │  (Session message         │
│   encryption)    │   encrypted chats)  │   encryption)             │
├──────────────────┴─────────────────────┴───────────────────────────┤
│                     LAYER 1: TLS 1.3 / WSS (Transport)            │
└────────────────────────────────────────────────────────────────────┘
```

---

## Threat Model

Understanding **who the attacker is** on a LAN shapes every security decision.

### Threat Actors

| Actor | Access Level | Primary Risk |
|---|---|---|
| **Passive LAN listener** | Sniffs network packets via managed switch | Reads unencrypted messages in transit |
| **ARP/DHCP poisoner** | Intercepts LAN traffic via layer-2 attack | Man-in-the-Middle on WSS connections |
| **Rogue device on LAN** | Unauthorized device joins the network | Spoofs server or client identity |
| **Malicious insider** | Has valid credentials + server access | Reads stored plaintext messages in DB |
| **IT admin overreach** | Full server filesystem/DB access | Reads message content and session keys |
| **Physical device theft** | Access to laptop/desktop | Reads locally cached messages and session keys |
| **WAN eavesdropper** | Intercepts inter-site traffic | Reads unencrypted packets over WAN link |

### Threat Model Summary

```
NOT in scope:  External nation-state actors, quantum computing (future)
IN scope:      All 7 actors above, physical loss of devices, compromised LAN infra
```

### Security Goals

1. **Confidentiality** — Only intended recipients can read messages
2. **Integrity** — Messages cannot be altered in transit or at rest without detection
3. **Authenticity** — Every message is provably from its claimed sender
4. **Forward Secrecy** — Compromising today's key reveals nothing of past messages
5. **Authentication** — Only authorised users can access the system
6. **Non-repudiation** — Actions are logged and attributable
7. **Availability** — Security mechanisms do not degrade LAN performance

---

## LL-SEC Protocol Overview

LL-SEC is a **4-layer, defence-in-depth** security protocol designed specifically for self-hosted LAN/WAN deployments. Each layer independently provides security — compromise of one layer does not break the layers above.

```
                    ┌─────────────────────────────────┐
                    │          Application Data        │
                    └─────────────────┬───────────────┘
                                      │
                    ┌─────────────────▼───────────────┐
                    │  LAYER 3: LL-VAULT              │  ← E2EE (client-only keys)
                    │  X25519 Key Agreement           │
                    │  + ChaCha20-Poly1305 AEAD       │
                    └─────────────────┬───────────────┘
                                      │
                    ┌─────────────────▼───────────────┐
                    │  LAYER 2: LL-MSG                │  ← Session encryption
                    │  HKDF-derived session keys      │
                    │  + AES-256-GCM                  │
                    └─────────────────┬───────────────┘
                                      │
                    ┌─────────────────▼───────────────┐
                    │  LAYER 1: WSS / TLS 1.3         │  ← Transport baseline
                    └─────────────────────────────────┘
```

### LL-SEC Design Principles

1. **Encrypt at the payload level, not just the transport** — even if TLS is stripped, data is still encrypted
2. **Server is always assumed untrusted** (for LL-VAULT mode) — servers relay ciphertext only
3. **Keys never cross network boundaries in plaintext** — only public components are transmitted
4. **Zero-knowledge storage where possible** — server cannot decrypt LL-VAULT messages
5. **Explicit authentication** — every message includes a verifiable sender signature

---

## Layer 1 — Transport Security

### 4.1 TLS 1.3 WebSocket Baseline

All LocalLink client-server WebSocket connections MUST use **TLS 1.3 (WSS)** with the following configuration:

**Mandatory TLS Settings:**

| Setting | Requirement |
|---|---|
| **TLS version** | 1.3 minimum (1.2 disabled) |
| **Cipher suites** | `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_256_GCM_SHA384` only |
| **Certificate** | Self-signed CA issued by LocalLink PKI (see §11) |
| **Client verification** | Optional mutual TLS for admin endpoints |
| **HSTS** | Enforced for all HTTP endpoints |
| **Session resumption** | Disabled (forces full TLS handshake — better forward secrecy) |

**NestJS WSS Configuration:**
```typescript
// main.ts — TLS bootstrap for LocalLink server
const httpsOptions = {
  key:  fs.readFileSync('./pki/server-key.pem'),
  cert: fs.readFileSync('./pki/server-cert.pem'),
  ca:   fs.readFileSync('./pki/locallink-ca.pem'),
  minVersion: 'TLSv1.3',
  ciphers: [
    'TLS_CHACHA20_POLY1305_SHA256',
    'TLS_AES_256_GCM_SHA384',
  ].join(':'),
};
const app = await NestFactory.create(AppModule, { httpsOptions });
```

---

### 4.2 LL-Handshake (Session Bootstrap)

The **LL-Handshake** is the initial session establishment between client and LocalLink server. It is an original protocol that establishes a **session binding token** (SBT) used to anchor all subsequent encrypted exchanges to the authenticated user identity.

#### LL-Handshake Flow

```
CLIENT                                              SERVER
  │                                                    │
  │── Step 1: ClientHello ─────────────────────────►  │
  │   { clientId, nonce_c, timestamp, ll_version }     │
  │                                                    │
  │  ◄──── Step 2: ServerChallenge ─────────────────  │
  │   { nonce_s, server_pubkey_fingerprint, token_id } │
  │                                                    │
  │── Step 3: ClientAuth ──────────────────────────►  │
  │   { token_id, HMAC-SHA256(nonce_c+nonce_s, pwd_derived_key) } │
  │                                                    │
  │  ◄──── Step 4: SessionBound ────────────────────  │
  │   { SBT (encrypted), session_id, expiry_ts }       │
  │                                                    │
  │  All future messages include session_id + SBT      │
  │  Server validates SBT before processing any cmd    │
```

**Session Binding Token (SBT):**
- A 256-bit random token, generated fresh per session
- Encrypted with the user's session key (derived in Step 3)
- Expires after **8 hours of inactivity** or **24 hours absolute**
- Invalidated on logout (server-side revocation list)

---

## Layer 2 — Message Encryption (LL-MSG)

LL-MSG provides **session-level encryption** for all messages flowing through LocalLink. Even if the transport (TLS) is compromised, messages are still encrypted at the application layer.

### 5.1 Key Derivation Flow (LL-KDF)

LL-MSG session keys are derived using **HKDF** (RFC 5869) from the authenticated session, producing separate keys for different message types.

```
┌──────────────────────────────────────────────────────────┐
│                   LL-KDF Key Tree                        │
├──────────────────────────────────────────────────────────┤
│                                                          │
│  MASTER_SECRET = HKDF-Extract(                           │
│      salt  = server_random || client_random,             │
│      IKM   = SBT_raw                                     │
│  )                                                       │
│                                                          │
│  ├── MSG_KEY   = HKDF-Expand(MASTER_SECRET, "ll-msg",   32) │
│  ├── FILE_KEY  = HKDF-Expand(MASTER_SECRET, "ll-file",  32) │
│  ├── NOTIF_KEY = HKDF-Expand(MASTER_SECRET, "ll-notif", 32) │
│  └── AUDIT_KEY = HKDF-Expand(MASTER_SECRET, "ll-audit", 32) │
│                                                          │
└──────────────────────────────────────────────────────────┘
```

**Key properties:**
- Each derived key is strictly scoped to one data type — compromise of FILE_KEY does not affect MSG_KEY
- Salt is session-unique — prevents cross-session key reuse
- `"ll-msg"` etc. are **context labels** (info values in HKDF) unique to LocalLink

---

### 5.2 Message Envelope Format

Every LocalLink message is wrapped in a standardised **LL-Envelope** before transmission:

```
LL-Envelope {
  ┌─────────────────────────────────────────────────┐
  │ Header (Plaintext — for routing only)            │
  │   session_id  : 16 bytes                         │
  │   msg_type    :  1 byte  (chat/file/call/system) │
  │   seq_number  :  8 bytes (monotonic, per sender) │
  │   timestamp   :  8 bytes (Unix ms)               │
  │   iv          : 12 bytes (random, per message)   │
  ├─────────────────────────────────────────────────┤
  │ Payload (AES-256-GCM encrypted)                  │
  │   sender_id   : UUID                             │
  │   body        : variable-length content          │
  │   padding     : random 0–64 bytes (hides length) │
  ├─────────────────────────────────────────────────┤
  │ Auth Tag (GCM tag — 16 bytes)                    │
  │   Covers: Header + Payload (AEAD construction)   │
  └─────────────────────────────────────────────────┘
}
```

**Why this construction?**
- **GCM auth tag covers the header** — routing metadata cannot be tampered with without detection
- **Random padding** — prevents traffic analysis from inferring message length/type
- **Monotonic sequence number** — detects replay attacks (server rejects out-of-order or repeated seq)
- **12-byte random IV per message** — with AES-256-GCM, IV collision probability is negligible at LAN scale

---

### 5.3 Integrity Verification Chain

In addition to per-message GCM tags, LocalLink maintains a **rolling hash chain** across messages in a session:

```
chain_0 = SHA3-256(session_id || "ll-chain-init")

chain_N = SHA3-256(chain_{N-1} || msg_seq_N || msg_payload_hash_N)
```

Each message's `chain_hash` is included in its envelope. The server validates that `chain_N` correctly extends `chain_{N-1}`. This means:
- **Deleting a message in transit** breaks the chain — immediately detectable
- **Reordering messages** breaks the chain — replay attacks are detected
- **Injecting a fake message** breaks the chain — requires knowledge of all prior hashes

This is an original construction distinct from any existing protocol. It uses SHA3-256, not SHA-256 (different from Telegram's approach).

---

## Layer 3 — End-to-End Encryption (LL-VAULT)

LL-VAULT is LocalLink's **end-to-end encrypted** secure chat mode. When two users open a VAULT session, the LocalLink server becomes a **blind relay** — it routes ciphertext but cannot read any content.

> **Activation:** Users explicitly activate LL-VAULT by clicking the 🔒 **"Vault Mode"** button in a conversation. VAULT sessions are indicated by a green shield icon.

### 6.1 LL-VAULT Key Agreement

LocalLink uses an original **three-phase key agreement** based on X25519 ECDH (RFC 7748). This is conceptually similar to Diffie-Hellman in principle but uses elliptic curve cryptography on Curve25519 rather than a finite-field DH group.

#### Phase 1 — Long-Term Identity Keys

Each LocalLink user has a **persistent identity keypair** generated at account creation:

```
User Identity:
  LL-ID-Private  = random 32 bytes  (stored encrypted in LL-LOCKER)
  LL-ID-Public   = X25519(LL-ID-Private)  (published to server identity store)
```

The server stores only `LL-ID-Public`. The private key never leaves the user's device.

#### Phase 2 — Ephemeral Session Keys (per VAULT chat)

Every VAULT session generates fresh ephemeral keypairs:

```
Alice:
  eph_priv_A = crypto.getRandomValues(32 bytes)
  eph_pub_A  = X25519(eph_priv_A)

Bob:
  eph_priv_B = crypto.getRandomValues(32 bytes)
  eph_pub_B  = X25519(eph_priv_B)
```

These ephemeral keys are **discarded immediately** after the VAULT session's root key is derived. They do not persist anywhere.

#### Phase 3 — Root Key Derivation (Double-Mix Construction)

LocalLink's **Double-Mix** key derivation is an original construction. It combines:
- Identity keys (for authentication — proves who you are)
- Ephemeral keys (for forward secrecy — ensures past sessions can't be recovered)

```
VAULT_ROOT_KEY derivation:

Mix_1 = X25519(eph_priv_A,  LL-ID-Public_B)   ← Alice's ephemeral × Bob's identity
Mix_2 = X25519(LL-ID-Private_A, eph_pub_B)    ← Alice's identity  × Bob's ephemeral
Mix_3 = X25519(eph_priv_A,  eph_pub_B)        ← Alice's ephemeral × Bob's ephemeral

VAULT_ROOT_KEY = HKDF-SHA3-256(
    IKM  = Mix_1 || Mix_2 || Mix_3,
    salt = "ll-vault-v1" || alice_id || bob_id || session_nonce,
    info = "ll-vault-root"
)
```

**Why three mixes?**
| Mix | Purpose |
|---|---|
| `Mix_1` | Authenticates Alice to Bob (only Alice's eph key + Bob's identity key produce this) |
| `Mix_2` | Authenticates Bob to Alice (symmetric — only Bob's eph key + Alice's identity key) |
| `Mix_3` | Pure forward secrecy — ephemeral × ephemeral means this is session-unique |

The combination of all three ensures **mutual authentication** + **perfect forward secrecy** simultaneously.

---

### 6.2 Sealed Message Construction

Messages in LL-VAULT are **doubly encrypted**: first with the VAULT session key, then transmitted over the LL-MSG session layer:

```
VAULT_SEND(plaintext, VAULT_ROOT_KEY):

  1. Generate msg_nonce = random 24 bytes
  2. Compute LL-VAULT-KEY = HKDF-SHA3-256(
         VAULT_ROOT_KEY,
         salt = msg_nonce,
         info = "ll-vault-msg-" || sequence_number
     )
  3. ciphertext = ChaCha20-Poly1305(
         key     = LL-VAULT-KEY,
         nonce   = msg_nonce[0:12],
         plaintext = plaintext,
         aad     = sender_id || recipient_id || sequence_number
     )
  4. Zero-fill LL-VAULT-KEY from memory
  5. Return { msg_nonce, ciphertext, poly1305_tag }
```

**Design choices explained:**
- **ChaCha20-Poly1305** (not AES-GCM) — avoids AES for the innermost layer so the two layers (LL-MSG uses AES-GCM, LL-VAULT uses ChaCha20) use different cipher families. Diversity reduces cascading cipher failures.
- **Per-message key derivation** — each message has its own unique key derived from ROOT_KEY + nonce + sequence number. Gaining one message key does not help decrypt other messages.
- **AAD includes sender and recipient ID** — an attacker cannot re-use ciphertext by changing the sender field; the authentication tag will fail.
- **Zero-fill after use** — per-message keys are wiped from memory immediately.

---

### 6.3 Forward Key Evolution (FKE)

LocalLink's **Forward Key Evolution** ensures that even if the current VAULT_ROOT_KEY is somehow exposed, past messages remain protected.

#### FKE Ratchet Mechanism

FKE is triggered by two independent conditions:

| Trigger | Condition | Rationale |
|---|---|---|
| **Volume trigger** | Every 50 messages sent in the VAULT session | Limits exposure per key epoch |
| **Time trigger** | 48 hours since last FKE | Ensures daily key rotation even in idle sessions |

**FKE Step Operation:**
```
FKE(current_root_key):

  1. ratchet_input  = HKDF-SHA3-256(
         IKM  = current_root_key,
         salt = current_timestamp_bytes,
         info = "ll-vault-fke-ratchet"
     )

  2. new_root_key   = ratchet_input[0:32]
  3. chain_secret   = ratchet_input[32:64]   ← used to re-confirm chain to peer

  4. Securely zero-fill current_root_key from memory (memset + memory barrier)
  5. Store new_root_key in LL-LOCKER (encrypted at rest)
  6. Signal peer: { fke_epoch_id, HMAC-SHA3-256(chain_secret, "fke-confirm") }
  7. Peer verifies HMAC, advances their own ratchet
  8. Both discard chain_secret after verification
```

**Key properties:**
- The old `current_root_key` is **irrecoverably erased** — you cannot go back
- `chain_secret` is used only to confirm the ratchet step was mutual — then also discarded
- FKE is one-directional; a leaked `new_root_key` cannot reverse-engineer `current_root_key`

---

## Layer 4 — Call Encryption (LL-STREAM)

LL-STREAM provides real-time, end-to-end encrypted voice and video calls. Media packets are encrypted at the client before transmission, even through the SFU relay.

### 7.1 Call Session Setup

```
Caller (Alice)                 LocalLink Server               Callee (Bob)
     │                               │                              │
     │── CALL_INVITE ───────────────►│──────────────────────────►  │
     │   { alice_call_pub,           │   (forwarded opaquely)      │
     │     encrypted_to_bob }        │                              │
     │                               │  ◄──── CALL_ACCEPT ─────── │
     │  ◄────────────────────────── │   { bob_call_pub,            │
     │   (forwarded opaquely)        │     encrypted_to_alice }     │
     │                               │                              │
     │  Alice & Bob independently derive CALL_ROOT_KEY             │
     │  (same Double-Mix construction from §6.1)                   │
     │                               │                              │
     │  LL-STREAM begins — server only relays encrypted RTP packets │
```

**alice_call_pub** and **bob_call_pub** are fresh ephemeral X25519 public keys, generated for this call only and discarded when the call ends.

---

### 7.2 Media Encryption Pipeline

Voice and video streams use a **split-key per-packet** encryption scheme. Every RTP packet gets its own unique nonce derived from the packet sequence number:

```
For each RTP packet (seq_num, payload):

  1. packet_key = HKDF-SHA3-256(
         CALL_ROOT_KEY,
         salt = "ll-stream-rtp",
         info = seq_num.to_bytes(8, 'big')
     )

  2. encrypted_payload = XChaCha20-Poly1305(
         key    = packet_key,
         nonce  = packet_key[0:24],      ← derived from key itself (24-byte nonce)
         msg    = payload,
         aad    = ssrc || seq_num || timestamp
     )

  3. Zero-fill packet_key

  4. Transmit: { ssrc, seq_num, timestamp, encrypted_payload, poly1305_tag }
```

**Why per-packet key derivation?**
- Packet loss on LAN is common — decryption must be independent per packet
- If a packet key leaks (memory dump during call), only that packet is exposed
- Server/relay sees only ciphertext — cannot reconstruct the stream

---

### 7.3 Trust Confirmation (LL-BADGE)

To defeat Man-in-the-Middle attacks during the call setup, LocalLink displays a **LL-BADGE** — a short, human-verifiable confirmation of the shared call key.

```
LL-BADGE Generation:

  raw = SHA3-256(CALL_ROOT_KEY || alice_id || bob_id)

  badge_words = []
  for i in [0, 4, 8, 12]:
      index = (raw[i] * 256 + raw[i+1]) % LL_WORDLIST_SIZE
      badge_words.append(LL_WORDLIST[index])

  display: badge_words joined by " — "
  Example: "ANCHOR — RIVER — CLOUD — DELTA"
```

**LL_WORDLIST** is a LocalLink-specific 1024-word list (not BIP-39, not any third-party list) of short, phonetically distinct English words. Users verbally confirm their displayed badges match before discussing sensitive matters.

> [!IMPORTANT]
> If the badges **do not match**, the call MUST be terminated immediately. A mismatch means a MitM attack is actively occurring on the LAN (e.g., ARP poisoning).

---

## Burn-After-Read Messages (LL-FLARE)

**LL-FLARE** is LocalLink's ephemeral message feature. Messages marked as FLARE are deleted from all locations after the recipient reads them (or after a configurable timer).

### LL-FLARE Lifecycle

```
┌─────────┐    [Read]    ┌───────────┐   [TTL expires]  ┌──────────────┐
│  SENT   │ ──────────► │  STARTED  │ ───────────────► │   DELETED    │
│(sealed) │             │ (timer on)│                   │ (all copies) │
└─────────┘             └───────────┘                   └──────────────┘
     │                                                         ▲
     └────────────────── [Pre-read TTL expires] ───────────────┘
```

### Database Schema — LL-FLARE Extension

```sql
-- Extend messages table
ALTER TABLE messages ADD COLUMN flare_mode     BOOLEAN   DEFAULT FALSE;
ALTER TABLE messages ADD COLUMN flare_ttl_sec  INTEGER   DEFAULT NULL;
ALTER TABLE messages ADD COLUMN flare_started_at TIMESTAMPTZ DEFAULT NULL;
ALTER TABLE messages ADD COLUMN flare_expires_at TIMESTAMPTZ DEFAULT NULL;
ALTER TABLE messages ADD COLUMN flare_pre_read_ttl_sec INTEGER DEFAULT NULL;

-- Read receipts trigger flare timer start
CREATE OR REPLACE FUNCTION start_flare_timer()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.is_read = TRUE AND OLD.is_read = FALSE THEN
    UPDATE messages
    SET flare_started_at = NOW(),
        flare_expires_at = NOW() + (flare_ttl_sec * INTERVAL '1 second')
    WHERE id = NEW.message_id AND flare_mode = TRUE;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
```

### FLARE Options (Configurable per message)

| Option | Values | Description |
|---|---|---|
| **Read timer** | 5s / 30s / 1m / 5m / 1h / 1d | Count down after first read |
| **Pre-read timer** | 24h / 48h / 7d / Never | Delete if unread after this time |
| **Screenshot guard** | On / Off | Warn sender if screenshot taken (Electron only) |
| **Deletion scope** | This device / All devices | Whether to purge server + other devices too |

### Screenshot Guard (Electron Implementation)

In Electron, prevent screen capture by setting the window property:
```typescript
// Activated when viewing a FLARE message
browserWindow.setContentProtection(true);  // macOS + Windows DRM flag

// When navigating away from FLARE message
browserWindow.setContentProtection(false);
```

---

## Encrypted Local Vault (LL-LOCKER)

LL-LOCKER is LocalLink's **encrypted local storage** for sensitive data on the user's device: session keys, VAULT identity keys, downloaded FLARE media, and local message cache.

### LL-LOCKER Architecture

```
┌─────────────────────────────────────────────────────────┐
│                  LL-LOCKER Layers                        │
├──────────────────────────────────────────────────────────┤
│  OS Keychain / Electron safeStorage                     │
│  → Uses OS-level encryption for Identity Keys           │
├──────────────────────────────────────────────────────────┤
│  LocalStorage Fallback (Web Only)                        │
│  → plain: prefix for unsupported environments           │
├──────────────────────────────────────────────────────────┤
│  Phase 4 Target: Argon2id + SQLite Encryption            │
│  → LOCKER_MASTER_KEY = Argon2id(OS_secret)               │
│  → SQLite: XChaCha20-Poly1305 (page-level)               │
└──────────────────────────────────────────────────────────┘
```

**Key Design Decisions:**
- **Argon2id** (not PBKDF2) — memory-hard, resists GPU/ASIC brute-force on stolen devices
- **Hardware-bound salt** — `hardware_id` ties the LOCKER to the specific machine; copying the database to another device renders it unreadable
- **Page-level encryption** — corrupt one page, the rest of the database remains intact
- **On logout:** LOCKER_MASTER_KEY is zero-filled in memory. Data on disk is unreadable without re-authenticating.

---

## File Transfer Security (LL-CARGO)

LL-CARGO defines how files are encrypted, transferred, and verified in LocalLink.

### LL-CARGO Package Format

```
LL-CARGO Package:
┌──────────────────────────────────────────────────────────┐
│ Manifest (encrypted with recipient's VAULT key)          │
│   filename       : string                                │
│   mime_type      : string                                │
│   file_size      : uint64                                │
│   total_segments : uint32                                │
│   file_hash      : BLAKE3(entire plaintext file)         │
│   cargo_key      : 32 bytes  (segment encryption key)   │
├──────────────────────────────────────────────────────────┤
│ Segment 0 (ChaCha20-Poly1305)                            │
│   seg_nonce      : 12 bytes (per-segment)                │
│   seg_data       : up to 1 MB of plaintext file data     │
│   seg_hash       : BLAKE3(seg_plaintext)                 │
│   auth_tag       : 16 bytes tag                          │
├──────────────────────────────────────────────────────────┤
│ Segment 1, 2, 3 ... (same structure)                     │
└──────────────────────────────────────────────────────────┘
```

**Notes:**
- **BLAKE3** for hashing (faster than SHA-256 on modern CPUs; not used by tdesktop which uses SHA-256)
- **1 MB segments** (vs Telegram's 512 KB) — optimised for GbE LAN throughput
- **Manifest encrypted separately** — metadata (filename, size) is also protected, not just content
- **cargo_key** in the manifest: the server stores only encrypted segments, never the key
- **Parallel segment uploads** — all segments upload simultaneously for maximum LAN speed

### Upload Flow

```
Client                  Server                    Recipient
  │                       │                           │
  ├─ Request upload_id ──►│                           │
  │◄─ upload_id ──────────┤                           │
  │                       │                           │
  ├─ Upload Seg 0,1,2...──►│ (parallel, any order)    │
  │  (all encrypted)      │                           │
  │                       │                           │
  ├─ Finalize + Manifest ─►│                          │
  │  (manifest encrypted  │                           │
  │   with recipient key) │                           │
  │                       │──── Notify recipient ────►│
  │                       │     { manifest_ref }      │
  │                       │                           │
  │                       │◄── Download manifest ─────┤
  │                       │    (decrypt with own key) │
  │                       │◄── Download segments ─────┤
  │                       │    (use cargo_key from    │
  │                       │     decrypted manifest)   │
```

---

## Authentication & Identity (LL-PASSPORT)

### Password Security

All passwords are hashed server-side using **Argon2id** before storage:

```typescript
// Server-side password hashing
import * as argon2 from 'argon2';

const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 65536,   // 64 MB RAM — resists GPU attack
  timeCost: 3,         // 3 iterations
  parallelism: 4,      // 4 threads
  hashLength: 32,
};

// Registration
const hashed = await argon2.hash(rawPassword, ARGON2_OPTIONS);

// Login verification
const valid = await argon2.verify(storedHash, rawPassword);
```

### JWT Token Design

LocalLink uses **short-lived JWTs** with a **refresh token rotation** strategy:

| Token Type | Lifetime | Storage |
|---|---|---|
| **Access Token** | 15 minutes | Memory only (never localStorage) |
| **Refresh Token** | 7 days (or until used) | HTTPOnly Secure cookie |
| **Refresh Token Rotation** | Generates new RT on each use | Old RT immediately invalidated |

**JWT Payload Structure:**
```json
{
  "sub"    : "user-uuid",
  "sid"    : "session-id",
  "role"   : "user|admin",
  "iat"    : 1740303119,
  "exp"    : 1740303119,
  "jti"    : "unique-token-id",
  "ll_ver" : "1"
}
```

**Signing Algorithm:** `HS256` (HMAC-SHA256) with 256-bit secret (Transitioning to `Ed25519` in Phase 5)

### LDAP / Active Directory Integration

For corporate deployments, LocalLink's LL-PASSPORT supports LDAP authentication:

```typescript
// LDAP auth flow (server-side)
async function ldapAuth(username: string, password: string) {
  const client = ldap.createClient({ url: process.env.LDAP_URL });
  
  // Bind as the user to verify credentials
  await client.bind(`cn=${username},${process.env.LDAP_BASE_DN}`, password);
  
  // Search for user attributes
  const entry = await client.search(process.env.LDAP_BASE_DN, {
    filter: `(sAMAccountName=${username})`,
    scope: 'sub',
    attributes: ['cn', 'mail', 'memberOf'],
  });
  
  return mapLdapEntryToLocalLinkUser(entry);
}
```

---

## Access Control & Permissions (LL-GATE)

### Role-Based Access Control (RBAC)

LocalLink uses an **11-bit capability mask** stored as a 16-bit integer per group membership. This is an original permission model, distinct from any third-party implementation:

```
LL-GATE Capability Mask (16-bit):

Bit 0  (0x0001) — POST_MESSAGE       : Send messages to conversation
Bit 1  (0x0002) — DELETE_OWN         : Delete own messages
Bit 2  (0x0004) — DELETE_ANY         : Delete any member's messages
Bit 3  (0x0008) — PIN_MESSAGE        : Pin/unpin messages
Bit 4  (0x0010) — INVITE_MEMBERS     : Invite new members
Bit 5  (0x0020) — REMOVE_MEMBERS     : Remove/ban members
Bit 6  (0x0040) — EDIT_GROUP_INFO    : Change name, avatar, description
Bit 7  (0x0080) — MANAGE_VAULT       : Enable/disable VAULT mode for group
Bit 8  (0x0100) — START_CALL         : Initiate voice/video calls
Bit 9  (0x0200) — MUTE_MEMBERS       : Mute members in calls
Bit 10 (0x0400) — PROMOTE_ADMIN      : Grant or revoke admin permissions
Bits 11-15      — Reserved for future use
```

**Predefined Role Templates:**

| Role | Mask (hex) | Capabilities |
|---|---|---|
| **Member** | `0x0091` | Post, Delete own, Invite, Start call |
| **Moderator** | `0x01FF` | All member + delete any, pin, remove, mute |
| **Admin** | `0x07FF` | All moderator + edit info, manage vault, promote |
| **Owner** | `0xFFFF` | All capabilities (future-proof) |

### Database Schema

```sql
CREATE TABLE group_members (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  group_id       UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  capability_mask SMALLINT NOT NULL DEFAULT 145,  -- 0x0091 = Member
  joined_at      TIMESTAMPTZ DEFAULT NOW(),
  invited_by     UUID REFERENCES users(id),
  UNIQUE(group_id, user_id)
);

-- Check permission inline
CREATE OR REPLACE FUNCTION has_capability(mask SMALLINT, cap SMALLINT)
RETURNS BOOLEAN AS $$ SELECT (mask & cap) = cap; $$ LANGUAGE SQL IMMUTABLE;
```

---

## Audit & Compliance (LL-LEDGER)

LL-LEDGER provides a **tamper-evident audit log** of all security-relevant events.

### Audit Events Logged

| Category | Events |
|---|---|
| **Authentication** | Login success/failure, logout, token refresh, MFA challenge |
| **Key Operations** | VAULT session created/ended, FKE ratchet step, SBT issued/revoked |
| **Access Control** | Permission changes, member add/remove, admin promotion |
| **Data Operations** | File upload/download, message deletion, FLARE message created/expired |
| **Security Events** | Failed integrity checks, chain hash mismatch, LL-BADGE mismatch reported |
| **Administrative** | Server config changes, user creation/deletion, LDAP sync |

### Tamper-Evident Log Design

Each audit log entry is chained to the previous using a BLAKE3 hash:

```sql
CREATE TABLE audit_log (
  id           BIGSERIAL PRIMARY KEY,
  event_time   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  event_type   VARCHAR(64) NOT NULL,
  actor_id     UUID,
  target_id    UUID,
  details      JSONB,
  prev_hash    BYTEA NOT NULL,   -- BLAKE3 hash of previous row
  row_hash     BYTEA NOT NULL    -- BLAKE3(prev_hash || event_time || event_type || actor_id || details)
);
```

Log entries form a **hash chain** — altering or deleting any entry invalidates all subsequent hashes, making tampering immediately detectable during audit.

---

## Database Encryption at Rest (LL-VAULT-DB)

The LocalLink server-side database must be encrypted at rest to protect against:
- Direct database file access by IT administrators
- Backup theft
- Disk image forensics

### Encryption Approach

**Option A — SQLCipher (SQLite deployments):**
```typescript
// Initialize encrypted SQLite with SQLCipher
import Database from 'better-sqlite3';

const db = new Database('./data/locallink.db', {
  // Key derived from server's master secret + hardware fingerprint
  password: await deriveServerDbKey(),
});
db.pragma(`key = "${dbKey}"`);
db.pragma('cipher_page_size = 4096');
db.pragma('kdf_iter = 256000');
db.pragma('cipher_hmac_algorithm = HMAC_SHA512');
db.pragma('cipher_kdf_algorithm = PBKDF2_HMAC_SHA512');
```

**Option B — PostgreSQL with pgcrypto + column-level encryption:**
```sql
-- Store encrypted columns for sensitive fields
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Encrypt a message body at INSERT time
INSERT INTO messages (id, conversation_id, sender_id, body_encrypted)
VALUES (
  gen_random_uuid(),
  $1, $2,
  pgp_sym_encrypt($3, current_setting('locallink.db_secret'))
);

-- Decrypt at SELECT time
SELECT pgp_sym_decrypt(body_encrypted, current_setting('locallink.db_secret'))
AS body FROM messages WHERE id = $1;
```

---

## Anti-Intrusion & Defence

### Rate Limiting & Brute Force Protection

```typescript
// Auth endpoint rate limiting (NestJS + custom middleware)
const AUTH_RATE_LIMITS = {
  login:          { windowMs: 15 * 60_000, max: 10 },   // 10 attempts per 15 min
  tokenRefresh:   { windowMs:      60_000, max: 20 },   // 20 per minute
  vaultInitiate:  { windowMs:  5 * 60_000, max:  5 },   // 5 vault setups per 5 min
};
```

### Network-Level Defences

| Defence | Mechanism | Protects Against |
|---|---|---|
| **WSS only** | Reject plain WS connections | Passive sniffing |
| **HSTS** | HTTP redirects to HTTPS permanently | Protocol downgrade |
| **Certificate pinning** | Electron client pins server cert hash | Rogue CA MitM |
| **IP allowlisting** | Admin panel restricted to specific LAN ranges | Unauthorized admin access |
| **WebSocket origin check** | Reject connections from non-LocalLink origins | CSRF via WebSocket |

### Certificate Pinning (Electron Client)

```typescript
// electron/main.ts — pin the LocalLink server certificate
app.on('certificate-error', (event, webContents, url, error, certificate, callback) => {
  const pinnedFingerprint = process.env.SERVER_CERT_FINGERPRINT; // Set at deploy time

  if (certificate.fingerprint === pinnedFingerprint) {
    event.preventDefault(); // Accept even if self-signed
    callback(true);
  } else {
    callback(false); // Reject — potential MitM
    dialog.showErrorBox(
      'Security Alert',
      'Server certificate does not match. Connection refused. Please contact IT.'
    );
  }
});
```

---

## Implementation Roadmap

### Phase 1 — Transport & Session Security (Weeks 1–2) 🔴 Critical
- [x] Generate LocalLink PKI: root CA + server certificate (`pki/` directory)
- [x] Configure NestJS with TLS 1.3 WSS (ChaCha20 + AES-256-GCM cipher suites only)
- [x] Implement LL-Handshake: nonce exchange, HMAC auth, SBT issuance
- [x] Implement LL-KDF: HKDF key tree (MSG_KEY, FILE_KEY, NOTIF_KEY, AUDIT_KEY)
- [x] Implement LL-MSG envelope: AES-256-GCM + rolling SHA3-256 chain
- [x] Add sequence number replay detection on server

### Phase 2 — End-to-End Encryption (Weeks 3–5) 🔴 Critical
- [x] Generate per-user X25519 identity keypairs at registration
- [x] Store identity private keys in LL-LOCKER (Argon2id + Electron safeStorage)
- [x] Implement LL-VAULT key agreement (Double-Mix: 3× X25519 + HKDF-SHA3-256)
- [x] Implement sealed message construction (per-message HKDF + ChaCha20-Poly1305)
- [x] Implement Forward Key Evolution (FKE ratchet: volume + time triggers)
- [x] VAULT mode UI: green shield indicator, key fingerprint display

### Phase 3 — Encrypted Calls (Weeks 6–8) 🟠 High
- [ ] Implement LL-STREAM call session setup (ephemeral X25519 per call)
- [ ] Implement per-packet RTP encryption (XChaCha20-Poly1305 + seq-derived key)
- [ ] Implement LL-BADGE generation and display (4-word human fingerprint)
- [ ] Integrate mediasoup SFU for group calls (server only sees ciphertext)
- [ ] Add DTLS-SRTP for WebRTC compatibility on WAN connections

### Phase 4 — File & Storage Security (Weeks 9–10) 🟠 High
- [x] Implement LL-CARGO: 1 MB segment encryption, BLAKE3 integrity, parallel upload
- [x] Implement LL-LOCKER: Identity key storage via safeStorage/localStorage
- [ ] Implement LL-FLARE: TTL schema, cleanup cron, Electron screenshot guard
- [ ] Server-side DB encryption (SQLCipher or pgcrypto column encryption)

### Phase 5 — Auth, Permissions & Hardening (Weeks 11–12) 🟡 Medium
- [x] Replace bcrypt with Argon2id for all password hashing
- [ ] Switch JWT signing from HS256 to EdDSA (Ed25519)
- [ ] Implement 16-bit LL-GATE capability mask + role templates
- [ ] Implement LL-LEDGER: BLAKE3-chained audit log table
- [ ] Certificate pinning in Electron client
- [ ] Rate limiting on all auth/sensitive endpoints
- [ ] LDAP / Active Directory integration for enterprise deployments

### Phase 6 — Verification & Penetration Testing (Weeks 13–14) 🟢 Review
- [ ] Internal security review of all LL-SEC protocol implementations
- [ ] Penetration test: ARP poisoning, rogue device, replay attacks
- [ ] Verify LL-BADGE correctly detects a simulated MitM
- [ ] Verify FKE correctly invalidates old keys after ratchet
- [ ] Verify LL-LEDGER chain is broken when a row is tampered
- [ ] Load test: 100 concurrent VAULT sessions on 1 Gbps LAN

---

## Cryptographic Dependency Stack

All cryptographic dependencies are from established, open standards. Zero code from tdesktop or MTProto is incorporated.

```
┌──────────────────────────────────────────────────────────┐
│              LocalLink Cryptographic Stack                │
├───────────────────────────┬──────────────────────────────┤
│  Algorithm                │  Standard / Library           │
├───────────────────────────┼──────────────────────────────┤
│  X25519 (Identity/ECDH)   │  RFC 7748 / @noble/curves     │
│  HS256 (JWT signing)      │  RFC 7518 / @nestjs/jwt       │
│  AES-256-GCM (LL-MSG)     │  NIST SP 800-38D / WebCrypto  │
│  ChaCha20-Poly1305        │  RFC 8439 / @noble/chacha     │
│  XChaCha20-Poly1305       │  libsodium-js extended nonce  │
│  HKDF-SHA3-256 (LL-KDF)   │  RFC 5869 / sha3 npm          │
│  Argon2id (passwords)     │  RFC 9106 / argon2 npm        │
│  BLAKE3 (hashing)         │  BLAKE3 spec / blake3 npm     │
│  TLS 1.3                  │  RFC 8446 / Node.js tls       │
│  DTLS-SRTP (calls)        │  RFC 5764 / mediasoup         │
└───────────────────────────┴──────────────────────────────┘
```

### Package List (package.json additions)

```json
{
  "dependencies": {
    "@noble/curves":     "^1.4.0",
    "@noble/chacha":     "^1.0.0",
    "@noble/hashes":     "^1.4.0",
    "argon2":            "^0.31.2",
    "blake3":            "^2.1.7",
    "better-sqlite3":    "^9.4.3",
    "mediasoup":         "^3.14.0",
    "jose":              "^5.2.0"
  }
}
```

---

## Security Priority Matrix

| Priority | Feature | Layer | Standard | Effort | Status |
|---|---|---|---|---|---|
| 🔴 **Critical** | TLS 1.3 WSS enforcement | Layer 1 | RFC 8446 | Low | `[x]` |
| 🔴 **Critical** | LL-Handshake (SBT) | Layer 1 | Original | Medium | `[x]` |
| 🔴 **Critical** | LL-MSG AES-256-GCM session encryption | Layer 2 | NIST | Medium | `[x]` |
| 🔴 **Critical** | SHA3-256 message chain (replay prevention) | Layer 2 | Original | Low | `[x]` |
| 🔴 **Critical** | LL-VAULT Double-Mix key agreement | Layer 3 | RFC 7748 | High | `[x]` |
| 🔴 **Critical** | Argon2id password hashing | Auth | RFC 9106 | Low | `[x]` |
| 🟠 **High** | LL-VAULT ChaCha20 sealed messages | Layer 3 | RFC 8439 | Medium | `[x]` |
| 🟠 **High** | Forward Key Evolution (FKE ratchet) | Layer 3 | Original | Medium | `[x]` |
| 🟠 **High** | LL-LOCKER (encrypted local store) | Storage | Argon2id | Medium | `[x]` |
| 🟠 **High** | LL-STREAM per-packet call encryption | Layer 4 | RFC 8439 | High | `[ ]` |
| 🟠 **High** | LL-BADGE call fingerprint verification | Layer 4 | Original | Low | `[ ]` |
| 🟠 **High** | Certificate pinning (Electron) | Transport | Original | Low | `[ ]` |
| 🟡 **Medium** | LL-FLARE ephemeral messages | Feature | Original | Medium | `[ ]` |
| 🟡 **Medium** | LL-CARGO encrypted file transfer | Feature | BLAKE3 | Medium | `[ ]` |
| 🟡 **Medium** | LL-GATE capability mask RBAC | Access | Original | Medium | `[ ]` |
| 🟡 **Medium** | LL-LEDGER chained audit log | Compliance | BLAKE3 | Medium | `[ ]` |
| 🟡 **Medium** | DB encryption at rest (SQLCipher) | Storage | OpenSSL | Low | `[ ]` |
| 🟢 **Low** | LDAP / AD integration | Auth | LDAP v3 | High | `[ ]` |
| 🟢 **Low** | Group call SFU (mediasoup) | Layer 4 | WebRTC | High | `[ ]` |
| 🟢 **Low** | Post-quantum readiness (CRYSTALS-Kyber) | Future | NIST PQC | High | `[ ]` |

---

## License & Originality Statement

> [!IMPORTANT]
> **All cryptographic protocol constructions in this document are original designs by the LocalLink development team.** The following third-party material has NOT been copied:
>
> - No MTProto protocol code or specification text from Telegram
> - No algorithm implementations from tdesktop (GPLv3)
> - No code from Signal Protocol (GPLv3)
> - No code from WhatsApp or any proprietary E2EE implementation
>
> **Primitives used** (AES, ChaCha20, HKDF, X25519, etc.) are from public domain IETF/NIST standards and are royalty-free for any use. The **compositions and constructions** (LL-KDF, LL-VAULT Double-Mix, LL-BADGE, FKE ratchet, LL-CARGO format, LL-LEDGER chain) are original to LocalLink.

---

*LocalLink Security Architecture — LL-SEC v1.0*  
*Document owner: LocalLink Development Team*  
*Last updated: 2026-02-24*  
*Classification: Internal — Technical*
