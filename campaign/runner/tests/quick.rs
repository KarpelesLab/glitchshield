//! Runs the quick campaign end to end: firmware build, simulator
//! self-test, every fault model, and the regression gate against the
//! recorded baseline. Needs the `riscv32imc-unknown-none-elf` target.

use std::process::Command;

#[test]
fn quick_campaign_does_not_regress() {
    let baseline = concat!(env!("CARGO_MANIFEST_DIR"), "/../baseline.txt");
    let output = Command::new(env!("CARGO_BIN_EXE_glitchshield-campaign"))
        .args(["--quick", "--no-symbolize", "--baseline", baseline])
        .output()
        .expect("cannot run the campaign");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "campaign failed ({}):\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("simulator self-test: ok"));
    assert!(stdout.contains("GATE: pass"));
}
