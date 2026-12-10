//! The build metadata must describe the binary that is running.

#[test]
fn build_time_is_a_parseable_utc_timestamp() {
    let time = meshlet_domain::build_time().expect("a normal build records its compile time");
    // `YYYY-MM-DD HH:MM:SS UTC` — the exact shape is part of the contract because
    // the settings panel prints it verbatim.
    assert_eq!(time.len(), 23, "unexpected shape: {time}");
    assert!(time.ends_with(" UTC"), "must state the zone: {time}");
    let (date, rest) = time.split_once(' ').expect("date and time");
    let parts: Vec<&str> = date.split('-').collect();
    assert_eq!(parts.len(), 3, "date must be YYYY-MM-DD: {date}");
    assert_eq!(parts[0].len(), 4, "four-digit year: {date}");
    let clock = rest.trim_end_matches(" UTC");
    let hms: Vec<&str> = clock.split(':').collect();
    assert_eq!(hms.len(), 3, "time must be HH:MM:SS: {clock}");
}

#[test]
fn build_time_is_plausible_not_epoch_zero() {
    let time = meshlet_domain::build_time().expect("recorded");
    // A build after 2020 and before 2100; catches a zeroed or mis-scaled value
    // (seconds vs milliseconds) without pinning the real clock.
    let year: i32 = time[..4].parse().expect("year parses");
    assert!(
        (2020..2100).contains(&year),
        "implausible build year {year} in {time}"
    );
}

#[test]
fn build_compiler_names_the_toolchain() {
    let compiler = meshlet_domain::build_compiler();
    assert!(
        compiler.starts_with("rustc "),
        "expected the rustc --version line, got {compiler:?}"
    );
    // A version number must follow, or the value says nothing useful.
    assert!(
        compiler.chars().any(|c| c.is_ascii_digit()),
        "no version in {compiler:?}"
    );
}

#[test]
fn build_channel_is_one_of_the_two_real_channels() {
    let channel = meshlet_domain::build_channel();
    assert!(
        channel == "stable" || channel == "dev",
        "unexpected build channel {channel:?}"
    );
}

/// Prints the embedded values so a human can confirm them against reality.
#[test]
fn show_build_metadata() {
    println!("version  = {}", meshlet_domain::build_version());
    println!("channel  = {}", meshlet_domain::build_channel());
    println!(
        "compiled = {}",
        meshlet_domain::build_time().unwrap_or_default()
    );
    println!("compiler = {}", meshlet_domain::build_compiler());
}
