# 🔀 PolyMorph-Engine — Polymorphic Shellcode Mutator

```
  ╔════════════════════════════════════════════════════════════════╗
  ║      PolyMorph-Engine — Polymorphic Shellcode Mutator        ║
  ║    XOR · Junk · Reorder · Substitute · Entropy Management    ║
  ║      Author: mazen91111 (parasite911)  ·  Red Team R&D      ║
  ╚════════════════════════════════════════════════════════════════╝
```

> **Every output is unique. Every hash is different.**  
> Generates polymorphic shellcode variants that evade signature-based detection through  
> XOR key rotation, junk instruction insertion, block reordering, and register substitution.

---

## ⚙️ Mutation Techniques

| Technique | Description | Effect |
|---|---|---|
| `xor` | Multi-byte XOR encoding with random keys | Eliminates static byte patterns |
| `junk` | Insert harmless NOP/junk instructions | Changes code structure and offsets |
| `reorder` | Shuffle independent code blocks | Alters control flow graph signature |
| `sub` | Substitute equivalent instructions | Modifies instruction encoding |

---

## 🧬 How It Works

1. **Load** raw shellcode from file or use built-in demo
2. **Apply** selected mutation techniques in pipeline
3. **Generate** unique decoder stub (x86/x64)
4. **Output** self-decoding polymorphic payload
5. **Verify** all variants have unique SHA-256 hashes

---

## 🚀 Installation

```bash
git clone https://github.com/mazen91111/PolyMorph-Engine.git
cd PolyMorph-Engine
pip install -r requirements.txt
```

---

## 🧪 Usage

```bash
# Demo mode with sample shellcode
python polymorph.py --demo

# Mutate a real shellcode file (5 variants)
python polymorph.py -f payload.bin -n 5

# x64 architecture, specific techniques
python polymorph.py -f shell.bin --arch x64 --techniques xor junk

# Generate 10 variants and save to directory
python polymorph.py -f payload.bin -n 10 -o output/

# XOR-only encoding
python polymorph.py --demo --techniques xor -n 3
```

---

## 📸 Example Output

```
══════════════════════════════════════════════════════════════════════════
  🔀 PolyMorph-Engine — Mutation Report
══════════════════════════════════════════════════════════════════════════
  Original Size    : 23 bytes
  Original SHA-256 : 2b1a4e3f...
  Original Entropy : 4.2891
  Variants Created : 5
  Unique Hashes    : 5/5 (100% polymorphic)

  [ MUTATION VARIANTS ]
  ──────────────────────────────────────────────────────────────────────

  Variant #1
    Techniques  : Register Substitution + Block Reordering + Junk Insertion + XOR Encode
    Size        : 23 → 58 bytes (+35)
    Hash        : 8f2c1a9e...
    Entropy     : 4.2891 → 7.1204
      Original  : [█████████████████░░░░░░░░░░░░░░░░]
      Mutated   : [████████████████████████████░░░░░]
    XOR Key     : a3f1c9e82b4d

  [ SIGNATURE EVASION SUMMARY ]
  ──────────────────────────────────────────────────────────────────────
  ✓ All 5 variants produce unique SHA-256 hashes
  ✓ XOR encoding eliminates static byte patterns
  ✓ Junk insertion changes code structure and offsets
  ✓ Block reordering alters control flow graph
  ✓ Register substitution modifies instruction encoding
```

---

## 🎯 Research Applications

- **AV/EDR Testing** — Test detection capabilities against polymorphic payloads
- **Signature Analysis** — Understand why static signatures fail
- **Entropy Research** — Study entropy changes across mutations
- **Red Team Ops** — Generate unique payloads for authorized engagements

---

## 👤 Author

**Mazen Obed** — [@mazen91111](https://github.com/mazen91111)  
*Malware Development | Red Team | Offensive Security Research*

---

## ⚠️ Disclaimer

> **For authorized security research and education ONLY.**  
> Use only in controlled lab environments or with explicit authorization.  
> The author bears no responsibility for misuse.

---

## 📄 License

MIT License

