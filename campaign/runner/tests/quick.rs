//! Runs the quick campaign end to end: firmware build, simulator
//! self-test, every fault model, and the regression gate against the
//! recorded baseline. Needs the `riscv32imc-unknown-none-elf` target; the
//! ARMv6-M run is skipped when `thumbv6m-none-eabi` is not installed.

use std::process::Command;
use std::sync::Mutex;

/// One campaign at a time: they share the firmware build directory.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn quick(arch: &str, baseline: &str) -> (bool, String, String) {
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let output = Command::new(env!("CARGO_BIN_EXE_glitchshield-campaign"))
        .args(["--quick", "--no-symbolize", "--arch", arch])
        .args(["--baseline", baseline])
        .output()
        .expect("cannot run the campaign");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn quick_campaign_does_not_regress() {
    let baseline = concat!(env!("CARGO_MANIFEST_DIR"), "/../baseline.txt");
    let (success, stdout, stderr) = quick("riscv32", baseline);
    assert!(success, "campaign failed:\n{stdout}\n{stderr}");
    assert!(stdout.contains("target riscv32imc-unknown-none-elf"));
    assert!(stdout.contains("simulator self-test: ok"));
    assert!(stdout.contains("GATE: pass"));
}

#[test]
fn quick_campaign_thumbv6m_does_not_regress() {
    let baseline = concat!(env!("CARGO_MANIFEST_DIR"), "/../baseline-thumbv6m.txt");
    let (success, stdout, stderr) = quick("thumbv6m", baseline);
    if !success && stderr.contains("target is not installed") {
        eprintln!("skipped: the thumbv6m-none-eabi target is not installed");
        return;
    }
    assert!(success, "campaign failed:\n{stdout}\n{stderr}");
    assert!(stdout.contains("target thumbv6m-none-eabi"));
    assert!(stdout.contains("simulator self-test: ok"));
    assert!(stdout.contains("GATE: pass"));
}
