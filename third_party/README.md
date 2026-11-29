# Firmware blobs (not committed)

EDK2 flash images are large (~64 MiB) and come from QEMU/UTM. Place or symlink:

- `edk2-aarch64-code.fd`
- `edk2-arm-vars.fd` (template; tests copy to a writable vars file)

Typical locations (also searched by `scripts/env.sh`):

```
~/Veltrix-Native-tools/cellar/qemu/*/share/qemu/edk2-aarch64-code.fd
~/Veltrix-Native-tools/cellar/qemu/*/share/qemu/edk2-arm-vars.fd
/Applications/UTM.app/Contents/Resources/qemu/edk2-aarch64-code.fd
```

Optional local copies:

```bash
ln -sf /Applications/UTM.app/Contents/Resources/qemu/edk2-aarch64-code.fd third_party/
cp "$HOME/Veltrix-Native-tools/cellar/qemu/11.1.3/share/qemu/edk2-arm-vars.fd" third_party/
```

License text: see UTM/QEMU `edk2-licenses.txt` or `licenses/NOTICE.md`.
