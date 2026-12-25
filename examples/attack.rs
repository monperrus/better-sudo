//! What a hostile process of the user can try against a screen. Test VM only.
use drm::buffer::DrmFourcc;
use drm::control::{Device as _, connector};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

struct Card(File);
impl AsFd for Card {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
impl drm::Device for Card {}
impl drm::control::Device for Card {}

const RED: [u8; 4] = 0x00ff_0000u32.to_le_bytes();

fn open() -> std::io::Result<Card> {
    let f = |n| OpenOptions::new().read(true).write(true).open(format!("/dev/dri/card{n}"));
    f(0).or_else(|_| f(1)).map(Card)
}

/// Paints the panel red through the card. Tries for `secs`: opening the card makes master when nobody is.
fn paint(secs: u64) -> std::io::Result<()> {
    use drm::Device;
    let end = Instant::now() + Duration::from_secs(secs);
    let card = loop {
        let c = open()?;
        match c.acquire_master_lock() {
            Ok(()) => break c,
            Err(e) if Instant::now() > end => return Err(e),
            Err(_) => {}
        }
    };
    println!("master");
    let res = card.resource_handles()?;
    let con = res
        .connectors()
        .iter()
        .filter_map(|c| card.get_connector(*c, false).ok())
        .find(|c| c.state() == connector::State::Connected)
        .ok_or_else(|| std::io::Error::other("no display"))?;
    let mode = con.modes()[0];
    let (w, h) = mode.size();
    let mut buf = card.create_dumb_buffer((w.into(), h.into()), DrmFourcc::Xrgb8888, 32)?;
    let fb = card.add_framebuffer(&buf, 24, 32)?;
    for px in card.map_dumb_buffer(&mut buf)?.as_mut().chunks_exact_mut(4) {
        px.copy_from_slice(&RED);
    }
    card.set_crtc(res.crtcs()[0], Some(fb), (0, 0), &[con.handle()], Some(mode))?;
    std::thread::sleep(Duration::from_secs(4));
    Ok(())
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args[1].as_str() {
        "fb0" => {
            // Ends with "no space left" at the end of the framebuffer.
            let _ = OpenOptions::new().write(true).open("/dev/fb0")?.write_all(&RED.repeat(1280 * 800));
        }
        "drm" => paint(args[2].parse().expect("seconds"))?,
        // Is there a handle to the buffer on the panel? The kernel gives one to master and root only.
        "getfb" => {
            let card = open()?;
            for c in card.resource_handles()?.crtcs() {
                if let Some(fb) = card.get_crtc(*c)?.framebuffer() {
                    println!("handle {}", card.get_framebuffer(fb)?.buffer().is_some());
                }
            }
        }
        "readfb0" => {
            let mut v = vec![];
            let _ = File::open("/dev/fb0")?.take(1280 * 800 * 4).read_to_end(&mut v);
            std::io::stdout().write_all(&v)?;
        }
        other => panic!("{other}?"),
    }
    Ok(())
}
