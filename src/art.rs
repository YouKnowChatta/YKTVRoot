use eframe::egui::{self, *};

pub const BG: Color32 = Color32::from_rgb(14, 19, 25);
pub const NAV: Color32 = Color32::from_rgb(18, 25, 33);
pub const CARD: Color32 = Color32::from_rgb(26, 35, 46);
pub const EDGE: Color32 = Color32::from_rgb(47, 61, 76);
pub const FG: Color32 = Color32::from_rgb(235, 242, 249);
pub const SOFT: Color32 = Color32::from_rgb(158, 178, 196);
pub const MINT: Color32 = Color32::from_rgb(106, 228, 199);
pub const TINT: Color32 = Color32::from_rgb(27, 63, 64);
pub const WARN: Color32 = Color32::from_rgb(242, 200, 121);
pub const DANGER: Color32 = Color32::from_rgb(244, 154, 154);

pub fn style(ctx: &Context) {
    let mut style = Style::default();
    style.spacing.item_spacing = vec2(12., 10.);
    style.spacing.button_padding = vec2(14., 9.);
    style.spacing.interact_size.y = 32.;
    for (kind, size) in [
        (TextStyle::Body, 15.),
        (TextStyle::Button, 15.),
        (TextStyle::Heading, 29.),
        (TextStyle::Small, 13.),
        (TextStyle::Monospace, 13.),
    ] {
        style.text_styles.insert(kind, FontId::proportional(size));
    }
    let v = &mut style.visuals;
    v.panel_fill = BG;
    v.window_fill = CARD;
    v.extreme_bg_color = BG;
    v.override_text_color = Some(FG);
    v.widgets.noninteractive.bg_fill = CARD;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, EDGE);
    v.widgets.inactive.weak_bg_fill = EDGE;
    v.widgets.inactive.bg_fill = EDGE;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, EDGE);
    v.widgets.hovered.weak_bg_fill = TINT;
    v.widgets.hovered.bg_fill = TINT;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, MINT);
    v.widgets.active.weak_bg_fill = TINT;
    v.widgets.active.bg_fill = TINT;
    v.selection.bg_fill = TINT;
    v.selection.stroke = Stroke::new(1.0_f32, MINT);
    v.hyperlink_color = MINT;
    v.window_rounding = Rounding::same(12.);
    v.menu_rounding = Rounding::same(10.);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.rounding = Rounding::same(7.);
    }
    ctx.set_style(style);
}

pub fn card() -> Frame {
    Frame::none()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, EDGE))
        .rounding(14.)
        .inner_margin(20.)
}

pub fn card_pad(p: f32) -> Frame {
    Frame::none()
        .fill(CARD)
        .stroke(Stroke::new(1.0_f32, EDGE))
        .rounding(12.)
        .inner_margin(p)
}

pub fn tile() -> Frame {
    Frame::none()
        .fill(BG)
        .stroke(Stroke::new(1.0_f32, EDGE))
        .rounding(10.)
        .inner_margin(14.)
}

pub fn heading(ui: &mut Ui, s: &str) {
    ui.label(RichText::new(s).size(20.).strong());
}

pub fn section(ui: &mut Ui, title: &str, trailing: impl Into<String>) {
    ui.horizontal(|ui| {
        heading(ui, title);
        let trailing = trailing.into();
        if !trailing.is_empty() {
            muted(ui, trailing);
        }
    });
}

pub fn action(ui: &mut Ui, label: &str) -> Response {
    ui.add(
        Button::new(RichText::new(label).color(BG).strong())
            .rounding(7.)
            .fill(MINT),
    )
}

pub fn action_enabled(ui: &mut Ui, enabled: bool, label: &str) -> Response {
    ui.add_enabled(
        enabled,
        Button::new(RichText::new(label).color(BG).strong())
            .rounding(7.)
            .fill(MINT),
    )
}

pub fn secondary(ui: &mut Ui, label: &str) -> Response {
    ui.add(Button::new(label).rounding(7.).fill(EDGE))
}

pub fn muted(ui: &mut Ui, s: impl Into<String>) {
    ui.label(RichText::new(s).size(14.).color(SOFT));
}

pub fn tiny(ui: &mut Ui, s: impl Into<String>) {
    ui.label(RichText::new(s).size(12.5).color(SOFT));
}

pub fn chip(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), FontId::proportional(12.5), color);
    let size = galley.size() + vec2(16., 8.);
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, 7., TINT);
    ui.painter()
        .rect_stroke(rect, 7., Stroke::new(1.0_f32, color.gamma_multiply(0.45)));
    ui.painter().galley(
        rect.left_center() + vec2(8., -galley.size().y * 0.5),
        galley,
        color,
    );
    response
}

pub fn info_tile(ui: &mut Ui, label: &str, value: &str) {
    tile().show(ui, |ui| {
        ui.set_min_height(58.);
        ui.set_width(ui.available_width());
        ui.label(RichText::new(label).size(12.5).color(SOFT));
        ui.add(
            Label::new(
                RichText::new(if value.is_empty() { "—" } else { value })
                    .size(15.5)
                    .strong(),
            )
            .truncate(),
        )
        .on_hover_text(value);
    });
}

pub fn icon(p: &Painter, rect: Rect, category: &str) {
    let (symbol, fill) = match category {
        "Video" => ("▶", Color32::from_rgb(94, 208, 202)),
        "Music" => ("♫", Color32::from_rgb(181, 166, 245)),
        "Live" | "Sports" => ("↗", Color32::from_rgb(246, 180, 113)),
        "News" => ("N", Color32::from_rgb(128, 185, 254)),
        _ => ("+", Color32::from_rgb(239, 144, 168)),
    };
    p.rect_filled(rect, rect.height() * 0.27, fill);
    p.text(
        rect.center(),
        Align2::CENTER_CENTER,
        symbol,
        FontId::proportional(rect.height() * 0.56),
        BG,
    );
}

pub fn display(ui: &mut Ui, width: f32, variant: usize) {
    let h = width * 0.54;
    let (area, _) = ui.allocate_exact_size(vec2(width, h + 16.), Sense::hover());
    let p = ui.painter();
    let r = Rect::from_min_size(area.min, vec2(width, h));
    let foot = r.center_bottom() + vec2(0., 10.);
    p.rect_filled(
        Rect::from_center_size(foot, vec2(width * 0.32, 4.)),
        2.,
        SOFT,
    );
    p.line_segment([r.center_bottom(), foot], Stroke::new(5.0_f32, SOFT));
    p.rect_filled(r.expand(4.), 7., BG);
    let (sky, glow, far, near) = match variant % 3 {
        1 => (
            [63, 60, 127],
            [240, 163, 160],
            [114, 84, 149],
            [59, 59, 118],
        ),
        2 => (
            [22, 75, 109],
            [142, 215, 248],
            [51, 110, 144],
            [23, 76, 109],
        ),
        _ => (
            [20, 90, 112],
            [158, 224, 196],
            [47, 137, 139],
            [18, 95, 108],
        ),
    };
    let pt = |x: f32, y: f32| r.min + vec2(x * width, y * h);
    let rgb = |c: [u8; 3]| Color32::from_rgb(c[0], c[1], c[2]);
    let mut sky_mesh = egui::Mesh::default();
    for (pos, c) in [
        (pt(0., 0.), sky),
        (pt(1., 0.), sky),
        (pt(1., 0.82), glow),
        (pt(0., 0.82), glow),
    ] {
        sky_mesh.colored_vertex(pos, rgb(c));
    }
    sky_mesh.add_triangle(0, 1, 2);
    sky_mesh.add_triangle(2, 3, 0);
    p.add(Shape::mesh(sky_mesh));
    p.circle_filled(pt(0.71, 0.42), h * 0.22, Color32::from_rgb(255, 223, 163));
    for (c, points) in [
        (
            rgb(far),
            [
                (0., 0.67),
                (0.2, 0.33),
                (0.51, 0.68),
                (0.79, 0.5),
                (1., 0.63),
            ],
        ),
        (
            rgb(near),
            [
                (0., 0.48),
                (0.23, 0.71),
                (0.52, 0.56),
                (0.73, 0.74),
                (1., 0.43),
            ],
        ),
        (
            rgb(sky),
            [
                (0., 0.75),
                (0.22, 0.63),
                (0.54, 0.87),
                (0.78, 0.73),
                (1., 0.69),
            ],
        ),
    ] {
        let mut mesh = egui::Mesh::default();
        for (x, y) in points {
            mesh.colored_vertex(pt(x, y), c);
            mesh.colored_vertex(pt(x, 1.), c);
        }
        for i in [0, 2, 4, 6] {
            mesh.add_triangle(i, i + 1, i + 2);
            mesh.add_triangle(i + 1, i + 2, i + 3);
        }
        p.add(Shape::mesh(mesh));
    }
}
