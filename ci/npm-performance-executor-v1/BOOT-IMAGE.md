# Existing boot image provenance and format

This is read-only closure of the boot-input prerequisite. It does not authorize timing, execute the guest, audit the guest operating system, or change the original proposed plan. No profile was created during this inspection.

The v2 integrity report streams the existing cached compressed image twice, requiring both compressed streams to match the publisher SHA512 and retained SHA256. It validates gzip CRC/size and hashes every decompressed byte. GPT primary header/table CRCs and the FAT32 EFI path are parsed from the verified decompressed prefix. The EFI PE machine is ARM64 (0xaa64), corroborating the official descriptor; this does not prove the kernel or all userland architecture. Backup GPT and every filesystem are not audited.

The official Colima0.10.3 [embedded image table](https://raw.githubusercontent.com/abiosoft/colima/v0.10.3/embedded/images/images.txt) names the Colima-core v0.10.4 ARM64 Docker asset and its SHA512. The separately retained [official checksum asset](https://github.com/abiosoft/colima-core/releases/download/v0.10.4/ubuntu-24.04-minimal-cloudimg-arm64-docker.raw.gz.sha512sum) agrees. The installed binary contains that exact URL and digest. The report records compressed and decompressed hashes, byte lengths, source URLs and retained metadata hashes.

For explicit local --disk-image and --force-disk-image=false, Colima [disk.go](https://raw.githubusercontent.com/abiosoft/colima/v0.10.3/environment/vm/lima/disk.go) checks existence and the embedded expected SHA512, selects exactly that local entry and returns before the default download path. A missing or invalid local image must fail. Lima2.2.0 [instance preparation](https://raw.githubusercontent.com/lima-vm/lima/v2.2.0/pkg/instance/start.go) requests decompression. Its [downloader](https://raw.githubusercontent.com/lima-vm/lima/v2.2.0/pkg/downloader/downloader.go) verifies the local digest and detects gzip magic even though this cached filename has no extension. A fresh absent profile/disk is essential: an existing destination can skip this copy path. Never silently resume a partial profile or substitute another image.

This establishes no implicit boot-image download fallback for the audited explicit-image path. It does not establish that all VM bootstrap components avoid downloads. Phase1 must retain bootstrap logs and actual generated configuration, report any dependency fetch honestly and refuse unapproved replacement boot images. User-level Lima configuration currently contains networks.yaml and its internal SSH identity, with no default.yaml or override.yaml observed; re-inventory before creation without copying or logging private key bytes.

Reproduce without mounting or booting:

    python3 ci/npm-performance-executor-v1/verify-boot-image.py --output validation/npm-performance-executor-v1/boot-image-integrity-NEW.json

The existing v1 report is retained as an earlier iteration; v2 binds architecture reads to the same validated decompressed stream. Independent peer review remains required before the separately authorized phase1 creation. Phase2 source/grants, correctness smoke, host eligibility and all timing cohorts remain pending.
