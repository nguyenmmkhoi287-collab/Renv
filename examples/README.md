# Renv Examples (`examples/`)

Run the multi-ecosystem inspection demo:

```bash
cargo run -p renv-examples
```

This creates temporary spec-compliant sample binaries (Windows PE `.exe`, Linux `.AppImage`, Android `.apk`, Apple `.ipa`, and WebAssembly `.wasm`), inspects their real contents through `renv-core`, and prints the detected format, target OS, CPU architecture, and recommended execution strategy for the current host.
