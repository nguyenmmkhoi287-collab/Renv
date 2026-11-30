//! Programmatic example showing how to inspect multi-ecosystem application artifacts
//! using `renv-core` and `renv-detect`.
//!
//! Run with: `cargo run -p renv-examples`

use std::fs;

use renv_core::RenvEngine;
use renv_detect::InspectOptions;
use renv_tests::{
    build_elf_fixture, build_macho64_fixture, build_pe_fixture, build_wasm_wasi_fixture,
    build_zip_fixture,
};

fn main() {
    let engine = RenvEngine::new();
    println!(
        "Detected Host: {} ({}, native ABI: {})\n",
        engine.host().os,
        engine.host().arch,
        engine.host().native_abi
    );

    let samples: Vec<(&str, Vec<u8>)> = vec![
        (
            "sample_win_app.exe",
            build_pe_fixture(0x8664, true, false, 2, false, false),
        ),
        (
            "sample_linux.AppImage",
            build_elf_fixture(true, true, 2, 62, true, None),
        ),
        (
            "sample_android.apk",
            build_zip_fixture(
                &[
                    ("AndroidManifest.xml", b"manifest"),
                    ("classes.dex", b"dex\n035\0"),
                    ("lib/arm64-v8a/libdemo.so", b"\x7fELF"),
                ],
                true,
            ),
        ),
        (
            "sample_ios.ipa",
            build_zip_fixture(
                &[
                    ("Payload/Demo.app/Info.plist", b"plist"),
                    (
                        "Payload/Demo.app/Demo",
                        &build_macho64_fixture(0x0100_000C, 2, true),
                    ),
                ],
                false,
            ),
        ),
        ("sample_wasi.wasm", build_wasm_wasi_fixture()),
    ];

    for (name, bytes) in samples {
        let mut path = std::env::temp_dir();
        path.push(format!("renv_example_{}_{}", std::process::id(), name));
        fs::write(&path, &bytes).expect("write example file");

        let report = engine
            .inspect(&path, &InspectOptions { compute_sha256: false })
            .expect("inspect sample");
        let _ = fs::remove_file(&path);

        let archs: Vec<&str> = report
            .application
            .architectures
            .iter()
            .map(|a| a.as_str())
            .collect();
        println!(
            "- {:<24} => {:<32} | OS: {:<14} | Arch: {:<16} | Strategy: {} [{}]",
            name,
            report.application.format.as_str(),
            report.application.guest_os.as_str(),
            archs.join(","),
            report.execution_plan.strategy.as_str(),
            report.execution_plan.status.as_str()
        );
    }
}
