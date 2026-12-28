//! Draws on the panel as DRM master. While this process is master no other can change what the panel shows.
use hardware_sudo::verify;
use hardware_sudo::view::{Row, Style};
use drm::buffer::{Buffer, DrmFourcc};
use drm::control::{AtomicCommitFlags, ClipRect, Device as ControlDevice, Mode, atomic::AtomicModeReq, connector, crtc, dumbbuffer::DumbBuffer, framebuffer, plane};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

const FONT: &[u8] = include_bytes!("../assets/terminus-bold-32x16.psf");
const GLYPH_W: usize = 16;
const GLYPH_H: usize = 32;
const GLYPHS_AT: usize = 32; // PSF2 header size

pub struct Card(File);
impl AsFd for Card {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}
impl drm::Device for Card {}
impl ControlDevice for Card {}

struct Output {
    buffer: DumbBuffer,
    fb: framebuffer::Handle,
    plane: plane::Handle,
    crtc: crtc::Handle,
    size: (usize, usize),
}

pub struct Screen {
    card: Card,
    outputs: Vec<Output>,
}

type Props = HashMap<String, (drm::control::property::Handle, u64)>;

fn props<H: drm::control::ResourceHandle>(card: &Card, handle: H) -> io::Result<Props> {
    let mut out = HashMap::new();
    for (&id, &value) in card.get_properties(handle)?.iter() {
        let info = card.get_property(id)?;
        out.insert(info.name().to_string_lossy().into_owned(), (id, value));
    }
    Ok(out)
}

fn set<H: drm::control::ResourceHandle>(req: &mut AtomicModeReq, handle: H, props: &Props, name: &str, value: u64) {
    if let Some((id, _)) = props.get(name) {
        req.add_raw_property(handle.into(), *id, value);
    }
}

fn need<H: drm::control::ResourceHandle>(req: &mut AtomicModeReq, handle: H, props: &Props, name: &str, value: u64) -> io::Result<()> {
    if !props.contains_key(name) {
        return Err(io::Error::other(format!("the graphics driver has no property {name}")));
    }
    set(req, handle, props, name, value);
    Ok(())
}

fn raw<H: drm::control::ResourceHandle>(h: H) -> u64 {
    let r: drm::control::RawResourceHandle = h.into();
    u32::from(r).into()
}

/// Tables that recolour a whole output.
const COLOUR_TABLES: &[&str] = &["GAMMA_LUT", "DEGAMMA_LUT", "CTM"];

impl Screen {
    /// Becomes DRM master and takes over every connected output.
    pub fn take() -> io::Result<Screen> {
        let mut last = io::Error::other("no graphics card with a connected display");
        for n in 0..8 {
            let Ok(file) = OpenOptions::new().read(true).write(true).open(format!("/dev/dri/card{n}")) else { continue };
            match Screen::on(Card(file)) {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn on(card: Card) -> io::Result<Screen> {
        use drm::Device;
        card.set_client_capability(drm::ClientCapability::UniversalPlanes, true)?;
        card.set_client_capability(drm::ClientCapability::Atomic, true)?;
        let res = card.resource_handles()?;
        let connectors: Vec<connector::Info> = res.connectors().iter().filter_map(|c| card.get_connector(*c, false).ok()).collect();
        if !connectors.iter().any(|c| c.state() == connector::State::Connected) {
            return Err(io::Error::other("no connected display"));
        }
        // The session gives master up before the console switch ends. Whoever else holds it now is hostile or broken.
        let end = Instant::now() + Duration::from_secs(1);
        while let Err(e) = card.acquire_master_lock() {
            if Instant::now() > end {
                return Err(io::Error::other(format!("another process controls the display ({e})")));
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        // One crtc and mode per connected output, keeping the current ones when they are standard: no flicker.
        let mut used: Vec<crtc::Handle> = vec![];
        let mut chosen: Vec<(connector::Handle, crtc::Handle, Mode)> = vec![];
        for c in connectors.iter().filter(|c| c.state() == connector::State::Connected && !c.modes().is_empty()) {
            let now = c.current_encoder().and_then(|e| card.get_encoder(e).ok()).and_then(|e| e.crtc()).and_then(|h| card.get_crtc(h).ok());
            let possible: Vec<crtc::Handle> = now.iter().map(|i| i.handle())
                .chain(c.encoders().iter().filter_map(|e| card.get_encoder(*e).ok()).flat_map(|e| res.filter_crtcs(e.possible_crtcs())))
                .collect();
            let Some(crtc) = possible.into_iter().find(|h| !used.contains(h)) else { continue };
            let mode = now.and_then(|i| i.mode()).filter(|m| c.modes().contains(m)).unwrap_or(c.modes()[0]);
            used.push(crtc);
            chosen.push((c.handle(), crtc, mode));
        }

        // The previous owner may have left planes over ours, or colour tables that hide text: reset all of it.
        let mut req = AtomicModeReq::new();
        for c in res.connectors() {
            let p = props(&card, *c)?;
            set(&mut req, *c, &p, "CRTC_ID", 0);
            if chosen.iter().any(|x| x.0 == *c) {
                for name in ["HDR_OUTPUT_METADATA", "Colorspace", "Broadcast RGB"] {
                    set(&mut req, *c, &p, name, 0);
                }
            }
        }
        for c in res.crtcs() {
            let p = props(&card, *c)?;
            for name in ["ACTIVE", "MODE_ID", "VRR_ENABLED", "SCALING_FILTER"].iter().chain(COLOUR_TABLES) {
                set(&mut req, *c, &p, name, 0);
            }
        }
        let planes: Vec<(plane::Handle, Props)> = card.plane_handles()?.into_iter().map(|h| props(&card, h).map(|p| (h, p))).collect::<io::Result<_>>()?;
        for (h, p) in &planes {
            need(&mut req, *h, p, "FB_ID", 0)?;
            need(&mut req, *h, p, "CRTC_ID", 0)?;
        }

        let mut outputs = vec![];
        let mut taken: Vec<plane::Handle> = vec![];
        for (conn, crtc, mode) in chosen {
            let size = (mode.size().0 as usize, mode.size().1 as usize);
            let buffer = card.create_dumb_buffer((size.0 as u32, size.1 as u32), DrmFourcc::Xrgb8888, 32)?;
            let fb = card.add_framebuffer(&buffer, 24, 32)?;
            let (h, p) = planes
                .iter()
                .find(|(h, p)| {
                    !taken.contains(h)
                        && p.get("type").is_some_and(|t| t.1 == drm::control::PlaneType::Primary as u64)
                        && card.get_plane(*h).is_ok_and(|i| res.filter_crtcs(i.possible_crtcs()).contains(&crtc))
                })
                .ok_or_else(|| io::Error::other("no primary plane"))?;
            taken.push(*h);
            need(&mut req, conn, &props(&card, conn)?, "CRTC_ID", raw(crtc))?;
            let cp = props(&card, crtc)?;
            need(&mut req, crtc, &cp, "MODE_ID", card.create_property_blob(&mode)?.into())?;
            need(&mut req, crtc, &cp, "ACTIVE", 1)?;
            for (name, value) in [
                ("FB_ID", raw(fb)), ("CRTC_ID", raw(crtc)), ("SRC_X", 0), ("SRC_Y", 0),
                ("SRC_W", (size.0 as u64) << 16), ("SRC_H", (size.1 as u64) << 16),
                ("CRTC_X", 0), ("CRTC_Y", 0), ("CRTC_W", size.0 as u64), ("CRTC_H", size.1 as u64),
            ] {
                need(&mut req, *h, p, name, value)?;
            }
            set(&mut req, *h, p, "rotation", 1);
            set(&mut req, *h, p, "alpha", 0xffff);
            set(&mut req, *h, p, "COLOR_PIPELINE", 0);
            set(&mut req, *h, p, "SCALING_FILTER", 0);
            outputs.push(Output { buffer, fb, plane: *h, crtc, size });
        }
        card.atomic_commit(AtomicCommitFlags::ALLOW_MODESET, req)?;
        Ok(Screen { card, outputs })
    }

    pub fn is_master(&self) -> bool {
        use drm::Device;
        // Succeeds without effect for the current master, fails with EBUSY if somebody else is.
        self.card.acquire_master_lock().is_ok()
    }

    /// Asks the driver what is on the display now. Empty: our picture and nothing else.
    pub fn problems(&self) -> io::Result<Vec<String>> {
        let get = |p: &Props, name: &str| p.get(name).map_or(0, |x| x.1);
        let ours: Vec<verify::Ours> = self.outputs.iter().map(|o| verify::Ours {
            plane: raw(o.plane) as u32,
            crtc: raw(o.crtc),
            fb: raw(o.fb),
            size: (o.size.0 as u64, o.size.1 as u64),
        }).collect();
        let mut planes = vec![];
        for h in self.card.plane_handles()? {
            let p = props(&self.card, h)?;
            planes.push(verify::Plane {
                id: raw(h) as u32,
                fb: get(&p, "FB_ID"),
                crtc: get(&p, "CRTC_ID"),
                place: ["CRTC_X", "CRTC_Y", "CRTC_W", "CRTC_H"].map(|n| get(&p, n)),
            });
        }
        let mut crtcs = vec![];
        for h in self.card.resource_handles()?.crtcs() {
            let p = props(&self.card, *h)?;
            crtcs.push(verify::Crtc {
                id: raw(*h),
                active: get(&p, "ACTIVE") == 1,
                tables: COLOUR_TABLES.iter().filter(|n| get(&p, n) != 0).map(|n| n.to_string()).collect(),
            });
        }
        Ok(verify::problems(&ours, &planes, &crtcs))
    }

    /// Text columns and rows that fit on every output.
    pub fn grid(&self) -> (usize, usize) {
        let w = self.outputs.iter().map(|o| o.size.0).min().unwrap_or(0);
        let h = self.outputs.iter().map(|o| o.size.1).min().unwrap_or(0);
        ((w / GLYPH_W).saturating_sub(2).max(20), (h / GLYPH_H).max(12))
    }

    pub fn draw(&mut self, rows: &[Row]) -> io::Result<()> {
        for o in &mut self.outputs {
            let pitch = o.buffer.pitch() as usize;
            {
                let mut map = self.card.map_dumb_buffer(&mut o.buffer)?;
                let bytes = map.as_mut();
                for px in bytes.chunks_exact_mut(4) {
                    px.copy_from_slice(&BACKGROUND.to_le_bytes());
                }
                for (r, row) in rows.iter().enumerate() {
                    for (c, (ch, style)) in row.iter().enumerate() {
                        glyph(bytes, pitch, o.size, (c + 1) * GLYPH_W, r * GLYPH_H, *ch, *style);
                    }
                }
            }
            let clip = ClipRect::new(0, 0, o.size.0 as u16, o.size.1 as u16);
            // Drivers that scan out memory directly do not implement it.
            match self.card.dirty_framebuffer(o.fb, &[clip]) {
                Err(e) if e.raw_os_error() != Some(libc::ENOSYS) => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }
}

const BACKGROUND: u32 = 0x0010_1830;

fn colours(style: Style) -> (u32, u32) {
    match style {
        Style::Normal => (0x00ff_ffff, BACKGROUND),
        Style::Dim => (0x0090_a0b8, BACKGROUND),
        Style::Title => (BACKGROUND, 0x00ff_ffff),
        Style::Good => (0x0080_f080, BACKGROUND),
        Style::Warn => (0x00ff_c040, BACKGROUND),
        Style::Escape => (0x0000_0000, 0x0050_c8ff),
    }
}

fn glyph(bytes: &mut [u8], pitch: usize, size: (usize, usize), x0: usize, y0: usize, ch: u8, style: Style) {
    let (fg, bg) = colours(style);
    if x0 + GLYPH_W > size.0 || y0 + GLYPH_H > size.1 {
        return;
    }
    let at = GLYPHS_AT + ch as usize * GLYPH_H * GLYPH_W / 8;
    for y in 0..GLYPH_H {
        let bits = u16::from_be_bytes([FONT[at + y * 2], FONT[at + y * 2 + 1]]);
        for x in 0..GLYPH_W {
            let colour = if bits >> (GLYPH_W - 1 - x) & 1 == 1 { fg } else { bg };
            let p = (y0 + y) * pitch + (x0 + x) * 4;
            bytes[p..p + 4].copy_from_slice(&colour.to_le_bytes());
        }
    }
}
