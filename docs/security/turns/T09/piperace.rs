// Does a pipe that Command::output() makes on one thread leak into a child another thread forks
// at that moment? Spawners start long-lived children (`sleep 3`, as a detached agent outlives
// its CLI) as fast as they can; the main thread times output() of `true`.
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
fn main() {
    let stop = Arc::new(AtomicBool::new(false));
    let spawned = Arc::new(AtomicU64::new(0));
    let mut threads = Vec::new();
    for _ in 0..4 {
        let (stop, spawned) = (stop.clone(), spawned.clone());
        threads.push(std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let mut c = Command::new("/bin/sleep");
                c.arg("3").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
                if std::env::args().nth(1).as_deref() == Some("fork") {
                    unsafe { c.pre_exec(|| Ok(())); }
                }
                let mut ch = c.spawn().unwrap();
                spawned.fetch_add(1, Ordering::Relaxed);
                std::thread::spawn(move || { let _ = ch.wait(); });
                std::thread::sleep(Duration::from_millis(2));
            }
        }));
    }
    let (mut slow, mut runs) = (0, 0);
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(40) {
        let t = Instant::now();
        let _ = Command::new("/usr/bin/true").stdin(Stdio::null()).output().unwrap();
        if t.elapsed() > Duration::from_millis(1000) { slow += 1; println!("output() took {:?}", t.elapsed()); }
        runs += 1;
    }
    stop.store(true, Ordering::Relaxed);
    for t in threads { t.join().unwrap(); }
    println!("runs {runs}, slow {slow}, spawned {}", spawned.load(Ordering::Relaxed));
}
