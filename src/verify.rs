//! What the graphics driver says is on the display, against what the screen asked for.

/// The picture this program put on one output.
pub struct Ours {
    pub plane: u32,
    pub crtc: u64,
    pub fb: u64,
    pub size: (u64, u64),
}

pub struct Plane {
    pub id: u32,
    pub fb: u64,
    pub crtc: u64,
    /// CRTC_X, CRTC_Y, CRTC_W, CRTC_H
    pub place: [u64; 4],
}

pub struct Crtc {
    pub id: u64,
    pub active: bool,
    /// Colour tables and matrices that are set.
    pub tables: Vec<String>,
}

/// Everything that could cover, move or recolour the picture. Empty: the display shows the picture and nothing else.
pub fn problems(ours: &[Ours], planes: &[Plane], crtcs: &[Crtc]) -> Vec<String> {
    let mut out = vec![];
    for o in ours {
        match planes.iter().find(|p| p.id == o.plane) {
            Some(p) if p.fb == o.fb && p.crtc == o.crtc && p.place == [0, 0, o.size.0, o.size.1] => {}
            _ => out.push(format!("our picture is not in place on output {}", o.crtc)),
        }
        if !crtcs.iter().any(|c| c.id == o.crtc && c.active) {
            out.push(format!("output {} is off", o.crtc));
        }
    }
    for p in planes.iter().filter(|p| p.fb != 0 && !ours.iter().any(|o| o.plane == p.id)) {
        out.push(format!("plane {} shows something else", p.id));
    }
    for c in crtcs {
        if c.active && !ours.iter().any(|o| o.crtc == c.id) {
            out.push(format!("output {} is on but not ours", c.id));
        }
        out.extend(c.tables.iter().map(|t| format!("output {} has {t}", c.id)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean() -> (Vec<Ours>, Vec<Plane>, Vec<Crtc>) {
        (
            vec![Ours { plane: 1, crtc: 50, fb: 9, size: (1920, 1080) }],
            vec![Plane { id: 1, fb: 9, crtc: 50, place: [0, 0, 1920, 1080] }, Plane { id: 2, fb: 0, crtc: 0, place: [0; 4] }],
            vec![Crtc { id: 50, active: true, tables: vec![] }, Crtc { id: 51, active: false, tables: vec![] }],
        )
    }

    #[test]
    fn a_clean_display_has_no_problem() {
        let (o, p, c) = clean();
        assert!(problems(&o, &p, &c).is_empty());
    }

    #[test]
    fn every_leftover_is_found() {
        type Break = fn(&mut Vec<Plane>, &mut Vec<Crtc>);
        let cases: [(Break, &str); 7] = [
            (|p, _| p[1].fb = 7, "plane 2 shows something else"),
            (|p, _| p[0].fb = 7, "not in place"),
            (|p, _| p[0].place[0] = 5000, "not in place"),
            (|p, _| p.clear(), "not in place"),
            (|_, c| c[0].tables.push("GAMMA_LUT".into()), "has GAMMA_LUT"),
            (|_, c| c[0].active = false, "output 50 is off"),
            (|_, c| c[1].active = true, "output 51 is on but not ours"),
        ];
        for (break_it, expected) in cases {
            let (o, mut p, mut c) = clean();
            break_it(&mut p, &mut c);
            let found = problems(&o, &p, &c).join("; ");
            assert!(found.contains(expected), "{expected}: {found}");
        }
    }
}
