//! Squarified treemap layout (Bruls/Huizing/van Wijk): rectangles whose
//! areas are proportional to the item weights, grouped into rows with
//! near-square aspect ratios so labels stay readable.

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LayoutRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl LayoutRect {
    pub fn area(&self) -> f32 {
        (self.w * self.h).max(0.0)
    }
    pub fn right(&self) -> f32 {
        self.x + self.w
    }
    pub fn bottom(&self) -> f32 {
        self.y + self.h
    }
}

/// Layout `weights` (one per item, in the given order) inside `rect`.
/// Returns one rect per input item, in input order. Zero-weight items get
/// a zero-area rect at the origin corner (callers filter them out).
pub fn squarify(weights: &[u64], rect: LayoutRect) -> Vec<LayoutRect> {
    let mut out = vec![
        LayoutRect {
            x: rect.x,
            y: rect.y,
            w: 0.0,
            h: 0.0
        };
        weights.len()
    ];
    if rect.w <= 0.0 || rect.h <= 0.0 || weights.is_empty() {
        return out;
    }
    // Indices of positive items, largest first (squarify wants sorted input).
    let mut order: Vec<usize> = (0..weights.len())
        .filter(|&i| weights[i] > 0)
        .collect();
    order.sort_by_key(|&i| std::cmp::Reverse(weights[i]));
    if order.is_empty() {
        return out;
    }
    let total: f64 = order.iter().map(|&i| weights[i] as f64).sum();
    let area = rect.area() as f64;
    // Scaled weights whose sum equals the rect area.
    let scaled: Vec<f64> = order
        .iter()
        .map(|&i| weights[i] as f64 / total * area)
        .collect();

    let mut remaining = rect;
    let mut row: Vec<usize> = Vec::new(); // positions into `scaled`
    let place_row = |row: &[usize], rect: LayoutRect, out: &mut Vec<LayoutRect>| {
        if row.is_empty() || rect.w <= 0.0 || rect.h <= 0.0 {
            return;
        }
        let row_sum: f64 = row.iter().map(|&p| scaled[p]).sum();
        if rect.w >= rect.h {
            // Vertical strip on the left.
            let strip_w = (row_sum / rect.h as f64) as f32;
            let mut y = rect.y;
            for &p in row {
                let h = if strip_w > 0.0 {
                    (scaled[p] / strip_w as f64) as f32
                } else {
                    0.0
                };
                out[order[p]] = LayoutRect {
                    x: rect.x,
                    y,
                    w: strip_w.min(rect.w),
                    h,
                };
                y += h;
            }
        } else {
            // Horizontal strip on top.
            let strip_h = (row_sum / rect.w as f64) as f32;
            let mut x = rect.x;
            for &p in row {
                let w = if strip_h > 0.0 {
                    (scaled[p] / strip_h as f64) as f32
                } else {
                    0.0
                };
                out[order[p]] = LayoutRect {
                    x,
                    y: rect.y,
                    w,
                    h: strip_h.min(rect.h),
                };
                x += w;
            }
        }
    };

    let mut i = 0;
    while i < scaled.len() {
        let side = remaining.w.min(remaining.h);
        if row.is_empty() {
            row.push(i);
            i += 1;
            continue;
        }
        let mut candidate: Vec<usize> = row.clone();
        candidate.push(i);
        if worst(&candidate, &scaled, side) <= worst(&row, &scaled, side) {
            row = candidate;
            i += 1;
        } else {
            place_row(&row, remaining, &mut out);
            remaining = shrink(remaining, &row, &scaled);
            row.clear();
        }
    }
    if !row.is_empty() {
        place_row(&row, remaining, &mut out);
    }
    out
}

fn worst(row: &[usize], scaled: &[f64], side: f32) -> f64 {
    if row.is_empty() || side <= 0.0 {
        return f64::INFINITY;
    }
    let s: f64 = row.iter().map(|&p| scaled[p]).sum();
    let mx = row.iter().map(|&p| scaled[p]).fold(0.0f64, f64::max);
    let mn = row
        .iter()
        .map(|&p| scaled[p])
        .fold(f64::INFINITY, f64::min);
    let side2 = (side as f64) * (side as f64);
    (side2 * mx / (s * s)).max(s * s / (side2 * mn))
}

fn shrink(rect: LayoutRect, row: &[usize], scaled: &[f64]) -> LayoutRect {
    let row_sum: f64 = row.iter().map(|&p| scaled[p]).sum();
    if rect.w >= rect.h {
        let strip_w = (row_sum / rect.h as f64) as f32;
        LayoutRect {
            x: rect.x + strip_w,
            y: rect.y,
            w: (rect.w - strip_w).max(0.0),
            h: rect.h,
        }
    } else {
        let strip_h = (row_sum / rect.w as f64) as f32;
        LayoutRect {
            x: rect.x,
            y: rect.y + strip_h,
            w: rect.w,
            h: (rect.h - strip_h).max(0.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn total_area(rects: &[LayoutRect]) -> f32 {
        rects.iter().map(|r| r.area()).sum()
    }

    #[test]
    fn areas_are_proportional_and_fill_rect() {
        let rect = LayoutRect {
            x: 0.0,
            y: 0.0,
            w: 200.0,
            h: 100.0,
        };
        let weights = [100u64, 50, 25, 25];
        let out = squarify(&weights, rect);
        assert_eq!(out.len(), 4);
        assert!((total_area(&out) - rect.area()).abs() < 1.0);
        // 100 is half the total -> half the area.
        assert!((out[0].area() - 10000.0).abs() < 50.0);
        assert!((out[1].area() - 5000.0).abs() < 50.0);
        for r in &out {
            assert!(r.x >= 0.0 && r.y >= 0.0);
            assert!(r.right() <= rect.right() + 0.01);
            assert!(r.bottom() <= rect.bottom() + 0.01);
        }
    }

    #[test]
    fn single_item_fills_rect() {
        let rect = LayoutRect {
            x: 5.0,
            y: 7.0,
            w: 80.0,
            h: 40.0,
        };
        let out = squarify(&[42], rect);
        assert!((out[0].area() - rect.area()).abs() < 0.01);
        assert_eq!(out[0].x, 5.0);
        assert_eq!(out[0].y, 7.0);
    }

    #[test]
    fn zero_and_empty_inputs_are_safe() {
        let rect = LayoutRect {
            x: 0.0,
            y: 0.0,
            w: 10.0,
            h: 10.0,
        };
        assert!(squarify(&[], rect).is_empty());
        let out = squarify(&[0, 0], rect);
        assert_eq!(out.len(), 2);
        assert_eq!(total_area(&out), 0.0);
        let out = squarify(&[0, 10], rect);
        assert_eq!(out[0].area(), 0.0);
        assert!((out[1].area() - 100.0).abs() < 0.01);
    }

    #[test]
    fn offset_rect_stays_inside() {
        let rect = LayoutRect {
            x: 100.0,
            y: 50.0,
            w: 300.0,
            h: 90.0,
        };
        let out = squarify(&[3, 2, 1, 1], rect);
        for r in &out {
            assert!(r.x >= 99.99 && r.y >= 49.99);
            assert!(r.right() <= rect.right() + 0.01);
            assert!(r.bottom() <= rect.bottom() + 0.01);
        }
        assert!((total_area(&out) - rect.area()).abs() < 1.0);
    }
}
