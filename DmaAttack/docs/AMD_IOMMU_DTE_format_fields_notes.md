# AMD IOMMU Spec — Device Table Entry (DTE) format & fields (study notes)

**Source**: *AMD I/O Virtualization Technology (IOMMU) Specification*, Publication **48882-PUB**, **Rev 3.10**, **Feb 2025**.  
**Covered pages (PDF viewer pages)**: ~**62–76** (Device Table + DTE format, Figure 7 + Table 7 and surrounding notes).

> These notes are **paraphrased** from the PDF (not a verbatim copy). They are intended to help you jump to the right parts of the spec quickly.

---

## 1) Device Table basics

- The **Device Table** is an **array of 256-bit (32-byte) entries** indexed by **DeviceID**.
- DeviceID space is up to **65,536 entries**, so a fully populated table can be up to **2 MiB**.
- The Device Table **base address and size** are controlled by the **Device Table Base Address Register** (MMIO offset 0000h).
- The table must be **4 KiB aligned** in system physical memory and its size must be a **multiple of 4 KiB**.
- Hardware fetch behavior: the IOMMU fetches **the entire 256-bit DTE in one transaction**.

**Where in the PDF**
- “Device Table is represented as an array of 256-bit entries…” + alignment/size + single-transaction fetch: around the start of **Section 2.2.2.1**.
- DTE field picture: **Figure 7**.
- Field meanings and “reserved/nonzero causes event” rules: **Table 7**.

---

## 2) What a DTE contains (high-level)

A DTE has three logical portions, each controlled by bits in the entry:

1. **Address translation portion** (host and optional guest/nested translation controls)
2. **Interrupt remapping portion**
3. **Interrupt virtualization portion**

Important note stated near the section intro: **guest translation cannot operate without nested translation**.

---

## 3) DTE physical layout

A DTE is **256 bits = 32 bytes = 4 qwords**:

- **qword0** = bits **63:0**
- **qword1** = bits **127:64**
- **qword2** = bits **191:128**
- **qword3** = bits **255:192**

Figure 7 shows all fields and bit ranges.

---

## 4) qword0 (bits 63:0) — host translation enable + host root pointer

### Key “enable” bits
- **V (bit 0)**: DTE valid (per-device).
- **TV (bit 1)**: translation information valid (per-device; controls whether translation settings are considered).
- **Mode (bits 11:9)**: host translation paging depth (GPA→SPA). Mode also constrains page-table entry “NextLevel” choices.
- **Host Page Table Root Pointer (bits 51:12)**: system physical address of the root page table (host translation).
- **IR/IW**: base read/write permission input for the effective permission computation.

### Guest-related bits also appear in qword0 (only meaningful when guest translation is supported/enabled)
- **GV / GLX** and pieces of **GCR3 TRP** are in this qword (see Figure 7 / Table 7 for the exact bit ranges).

---

## 5) qword1 (bits 127:64) — DomainID + misc per-device controls

Commonly referenced fields in this qword:
- **DomainID[15:0]**: domain tag used for caching/tagging and log attribution.
- **I (ATS/IOTLB enable)**: controls how ATS translation requests are handled for the device.
- **IoCtl/SysMgt**: how port-I/O / system-management address ranges are handled (block / forward / translate-as-memory, etc.).
- **SA/SE**: suppression controls for IO_PAGE_FAULT logging (device memory accesses).
- **SD (snoop disable)** and **Cache (IOTLB cache hint)**: page-walk snoop behavior and caching hints.
- Portions of **GCR3 Table Root Pointer** appear here (guest translation context).

---

## 6) qword2 (bits 191:128) — interrupt remapping

Key interrupt fields:
- **IV (bit 128)**: interrupt mapping valid.
- **IntTabLen / IG**: interrupt table size encoding and “ignore unmapped interrupts” behavior.
- **Interrupt Table Root Pointer**: base (system physical) pointer used for interrupt remapping tables.
- **IntCtl** and pass-through controls for legacy/arbitrated interrupt message types (INIT, NMI, ExtInt, LINT0/1, etc.).

---

## 7) qword3 (bits 255:192) — interrupt virtualization + guest identifiers + attribute overrides

Key fields shown in Figure 7 / Table 7:
- **vImuEn**: marks device as using IOMMU virtualization controls (vIOMMU).
- **GDeviceID / GuestID**: guest-facing identifiers.
- **AttrV / Mode0FC / SnoopAttribute**: attribute override controls (primarily influencing certain ATS response attributes).

---

## 8) “Reserved bits” and error/event behavior

Table 7 calls out:
- Many regions are **reserved** and must be programmed to **0**.
- In several cases (when V=1, and for some fields also when TV=1/IV=1), **non‑zero reserved bits** are treated as an **illegal DTE** condition and can generate an **ILLEGAL_DEV_TABLE_ENTRY** event.

---

## 9) Software update & invalidation notes (high signal)

The section after Table 7 describes update sequencing rules, e.g.
- Updating interrupt remapping fields may be done with a **single 64-bit write**, followed by an **INVALIDATE_DEVTAB_ENTRY** when required (depending on prior IV/V state).
- Similar guidance exists for updating translation-related fields (often requiring atomicity constraints + invalidation).

---

## 10) Quick “where do I look?” map

- **Figure 7**: best single picture of **all DTE bit ranges**.
- **Table 7**: authoritative field meanings + constraints.
- The paragraphs right before/after Figure 7/Table 7: fetch granularity, alignment/size, and update/invalidation rules.
