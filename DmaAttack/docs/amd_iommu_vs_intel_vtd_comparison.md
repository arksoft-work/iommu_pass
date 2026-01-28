# AMD IOMMU (AMD‑Vi) vs Intel VT‑d — spec-oriented comparison

References used while drafting:
- AMD I/O Virtualization Technology (IOMMU) Specification, **48882‑PUB Rev 3.10 (Feb 2025)**
- Intel® VT‑d Architecture Specification, **D51397‑010 Rev 3.0** (used here because it is publicly accessible online)

> Note: different revisions add features (especially around PASID/scalable mode). Always cross-check against the exact revision you’re using.

---

## 1) “What is the per-device entry?”

### AMD: **Device Table Entry (DTE)**
- One “Device Table” is an array of **256‑bit entries (32 bytes)**.
- Each device’s entry is indexed by **DeviceID** and the IOMMU reads an entire DTE in one 256‑bit transaction.

### Intel: **Root / Context** (Legacy) and **Scalable Mode Context** (+ PASID tables)
- Legacy: **Root Table** (indexed by Bus) → **Context Table** (indexed by Device/Function) → Domain + page tables.
- Scalable Mode: **Scalable-mode Root/Context** + **PASID Directory / PASID Tables** for per-process address spaces.

---

## 2) How devices map to “domains”

### AMD
- DTE contains the device’s translation configuration (mode, permissions, and pointers/IDs that select translation context).
- AMD also supports **Device Table Segments** (multiple segments, programmable base + size), so the DTE storage can be partitioned by DeviceID ranges.

### Intel
- A device request is first mapped to a **Domain** via context information:
  - Legacy: Root-entry → Context-entry.
  - Scalable Mode: Scalable context-entry can enable PASID and point to PASID structures.

---

## 3) Page tables / translation structures

### AMD
- Uses **Host Page Tables** that are explicitly described as a multi-level tree of **4KB pages**; entries are **64-bit** and are **AMD64 page-table compatible**.
- Permission is controlled by DTE-level bits (e.g., IR/IW) AND page-entry permission bits; effective permissions are “ANDed” across levels.

### Intel
- Uses **Second-level paging structures** that are EPT-compatible in format/behavior.
- Access rights are controlled by the paging-structure entry bits (e.g., R/W/X) across the walk, and the implementation may cache translation and access-right info.
- With PASID/scalable mode, VT-d can do:
  - First-level translation (per-process)
  - Second-level translation (per-domain)
  - Nested translation (first-level accesses themselves are second-level translated)

---

## 4) Invalidation / coherency model

### AMD
- Uses a **Command Buffer** in system memory. Software writes 128-bit commands and updates a tail pointer; the IOMMU consumes FIFO at its own pace.
- For strict ordering/completion semantics, software uses **COMPLETION_WAIT**.

### Intel
- Uses either register-based invalidation or **Queued Invalidation (QI)**. When QI is enabled, commands must be issued via the IQ (FIFO descriptors).
- VT-d defines explicit ordering patterns: context-cache invalidation → (PASID-cache invalidation) → IOTLB invalidation, plus “invalidation wait” descriptors.

---

## 5) Interrupt remapping

Both specs define interrupt remapping architectures as a peer feature to DMA remapping, with their own tables and invalidation rules.

---

## 6) PASID / ATS / PRI

### AMD
- The AMD spec explicitly discusses **PASID**, **ATS**, and **PRI** support (and how requests with PASID can be handled).

### Intel
- Scalable mode heavily integrates PASID, with scalable context entries enabling PASID and pointing at PASID directory/tables.
- VT-d has defined “requests-with-PASID” behaviors and separate invalidation guidance.

---

## 7) Multiple IOMMU / multiple remapping units

### AMD
- ACPI IVRS/IVHD structures describe IOMMU units and system-wide IOMMU information; platforms may have more than one IOMMU.

### Intel
- The architecture supports platforms exposing **multiple remapping hardware units**, each covering a subset of devices; BIOS reports them via ACPI DMAR structures (DRHD, etc.).
- If translation structures are shared across units, software must invalidate on **each** unit that shares the modified structures.

---

## 8) Practical “concept mapping” cheat sheet

| Concept | AMD term | Intel term |
|---|---|---|
| Per-device translation/context | DTE (Device Table Entry) | Context entry (legacy) / Scalable-mode context entry |
| Device→domain mapping | Device Table (indexed by DeviceID) | Root table → context table (legacy) |
| Per-domain page-table pointer | In DTE (host/guest pointers) | SLPTPTR/SSPTPTR etc (context/PASID entries) |
| IOTLB/cache invalidation interface | Command Buffer commands | Register invalidation or Queued Invalidation descriptors |
| Interrupt remapping | Interrupt remapping tables | Interrupt Remapping Table + IRTE |
| Multi-unit discovery | ACPI IVRS/IVHD | ACPI DMAR (DRHD, RMRR, ATSR…) |
