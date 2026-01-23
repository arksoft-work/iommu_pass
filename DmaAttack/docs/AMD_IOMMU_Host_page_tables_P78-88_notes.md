# AMD IOMMU Spec — Host I/O page tables (PDF pages ~78–88) (study notes)

**Source**: *AMD I/O Virtualization Technology (IOMMU) Specification*, Publication **48882-PUB**, **Rev 3.10**, **Feb 2025**.  
**Covered pages (PDF viewer pages)**: ~**78–88** (start near the end of DevTblSeg, then **Host I/O page tables**, Table 14/15, Figures 8/9/11, and Host Access/Dirty notes).

> These notes are **paraphrased** from the PDF (not a verbatim copy).

---

## 1) How the DTE points to host page tables

For **host DMA translation** (GPA → SPA):
- The device’s **DTE** supplies:
  - **Host Page Table Root Pointer** (system physical address), and
  - **Mode** (translation depth / maximum level).
- The IOMMU uses those to **walk the I/O page tables**.

(See DTE format: Figure 7 + Table 7. The walk description begins in the host page table section around page 79.)

---

## 2) Host I/O page table structure (core rules)

### 2.1 Tables and entry size
- Page tables are **4 KiB** each.
- Each table holds **512 entries** because each entry is **8 bytes**.
- Indexing: each level consumes a group of **virtual-address bits** (typically **9 bits**) to select the 8-byte entry for that level.
- Each fetched entry is either:
  - a **page directory entry (PDE)** pointing to the next-lower table, or
  - a **page translation entry (PTE)** that supplies the final mapped page address.

### 2.2 PDE vs PTE is determined by `NextLevel`
- A **PTE** is identified when `NextLevel` is **0h** or **7h**.
- A **PDE** is when `NextLevel` is **neither 0h nor 7h**.
- If a PDE’s `NextLevel` exceeds a hardware limit (named in the spec via a capability field), the access generates an **IO_PAGE_FAULT**.

---

## 3) Page table levels and default page sizes (Table 15)

Table 15 lists, for each level:
- which address bits select the entry, and
- the **default page size** associated with a translation entry at that level.

The default sizes match the familiar “4KiB / 2MiB / 1GiB …” progression when you terminate at lower levels, and can extend to 5- and 6-level modes when enabled.

Use Table 15 as the “index bit-slice” reference when you’re decoding a walk.

---

## 4) Present bit (`PR`) and not-present behavior (Figure 8)

- Every entry has a **Present (PR)** bit.
- If **PR = 0**, the remainder of the entry is ignored and the page is treated as **not present**, which leads to **IO_PAGE_FAULT** behavior.

Figure 8 shows the PR=0 “not present” format (bits ignored).

---

## 5) PTE format when PR=1 (Figure 9 + Table 17)

Figure 9 shows the common “PR=1” entry format:
- Permissions: **IR** (read), **IW** (write)
- Attributes: **U** (user) and **FC** (some transaction attribute forwarding control)
- **Page Address**: the (system physical) base address of the mapped page
- **NextLevel**: set to **0** or **7** to indicate a translation (leaf) entry
- Status bits: **A** (Accessed), **D** (Dirty) exist in the format (host setting depends on capability + DTE[HAD])

### Effective permission rule (high value)
- The spec explicitly states that effective **IR/IW** are computed by cumulatively AND’ing:
  - the DTE’s IR/IW, and
  - the IR/IW from each PDE/PTE encountered in the walk.
- If levels are skipped, the skipped level’s IR/IW are treated as **1** for the AND computation.

This is the key mechanism for “which RAM is allowed”:
- Only pages that have PR=1 and pass the cumulative permission AND can be accessed.

---

## 6) PDE format / next-table address (Table 18 area)

When an entry acts as a **PDE**:
- Its **address field** is interpreted as the **SPA of the next page table**.
- `NextLevel` indicates which level the next table corresponds to.
- `NextLevel` **must not exceed** the DTE’s `Mode`.

This gives software freedom to structure a walk tree and (when permitted) to **skip levels**, subject to the rules in the example figures.

---

## 7) Page size encodings and “larger-than-default” pages (Table 14)

Table 14 illustrates examples of how larger page sizes are encoded and when replication/constraints apply. The spec’s host page table design generalizes processor-style paging by allowing:
- different page sizes, and
- a rule set to keep indexing consistent when page size consumes bits that would otherwise index unique PTEs.

Use Table 14 when you see page sizes like **8 KiB / 16 KiB / 4 MiB / 4 GiB** in examples and want to understand how they’re represented.

---

## 8) Walk example with skipped level + 2 MiB page (Figure 11)

Figure 11 walks through:
- mapping input GPA bits into per-level offsets,
- a scenario where a level offset is zero (enabling a **skipped level** in practice),
- and the final translation landing in a **2 MiB** physical page.

This is a good “sanity check” diagram when implementing a software walker or verifying a DTE+PT configuration.

---

## 9) Host Access / Host Dirty support (Section 2.2.3.1 / 2.2.3.2)

The spec describes optional support for the IOMMU to set:
- **A (Accessed)** bits in host page tables (Host Access Support), and
- **D (Dirty)** bits in host page tables (Host Dirty Support),

controlled by capability bits and enabled/selected via **DTE[HAD]** settings.

---

## 10) Practical interpretation: “allowed RAM” for a device

Given a device’s DTE:
- the device can access **exactly** the set of **system physical pages** that are reachable via:
  - a successful page-table walk from the DTE’s host root pointer, and
  - a leaf PTE (translation entry) with **PR=1**, and
  - a successful cumulative IR/IW permission computation.

Everything else results in not-present or permission-failure behavior → IO_PAGE_FAULT / target abort mechanisms described elsewhere.

---

## 11) Quick “where do I look?” map (pages 78–88)

- **Table 14**: example page size encodings
- **Table 15**: index bit groups per level + default page sizes
- **Figure 8**: PR=0 not-present entry
- **Figure 9**: PR=1 translation entry (PTE) format
- **Table 17**: PTE fields (permissions + how effective permissions are computed)
- **PDE discussion + Table 18**: next-table pointer and NextLevel rules
- **Figure 11**: walk example with a skipped level and 2 MiB page
- **Sections 2.2.3.1 / 2.2.3.2**: host A/D-bit update support
