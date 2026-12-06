use super::types::{AffinePoint, CurveParams, CurvePoint, ScalarMulStep};
use num_bigint::BigUint;
use num_traits::Zero;

fn mod_sub(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    let a = a % p;
    let b = b % p;
    if a >= b { a - b } else { p - b + a }
}

fn field_mul(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a * b) % p
}

// Fermat's little theorem: a^(p-2) mod p — valid only when p is prime.
// Panics on zero: callers rule out the cases (P + (-P), doubling y = 0) where it can occur.
pub fn field_inv(a: &BigUint, p: &BigUint) -> BigUint {
    assert!(!a.is_zero(), "field_inv: zero has no inverse");
    a.modpow(&(p - BigUint::from(2u32)), p)
}

fn apply_double_formula(point: &AffinePoint, params: &CurveParams) -> (AffinePoint, BigUint) {
    let x_sq = field_mul(&point.x, &point.x, &params.p);
    let three_x_sq = (BigUint::from(3u32) * x_sq) % &params.p;
    let numerator = (&three_x_sq + &params.a) % &params.p;
    let two_y = (BigUint::from(2u32) * &point.y) % &params.p;
    let lambda = field_mul(&numerator, &field_inv(&two_y, &params.p), &params.p);
    let lambda_sq = field_mul(&lambda, &lambda, &params.p);
    let two_x = (BigUint::from(2u32) * &point.x) % &params.p;
    let x3 = mod_sub(&lambda_sq, &two_x, &params.p);
    let y3 = mod_sub(
        &field_mul(&lambda, &mod_sub(&point.x, &x3, &params.p), &params.p),
        &point.y,
        &params.p,
    );
    (AffinePoint { x: x3, y: y3 }, lambda)
}

fn apply_add_formula(a: &AffinePoint, b: &AffinePoint, params: &CurveParams) -> (AffinePoint, BigUint) {
    let dy = mod_sub(&b.y, &a.y, &params.p);
    let dx = mod_sub(&b.x, &a.x, &params.p);
    let lambda = field_mul(&dy, &field_inv(&dx, &params.p), &params.p);
    let lambda_sq = field_mul(&lambda, &lambda, &params.p);
    let x3 = mod_sub(&mod_sub(&lambda_sq, &a.x, &params.p), &b.x, &params.p);
    let y3 = mod_sub(
        &field_mul(&lambda, &mod_sub(&a.x, &x3, &params.p), &params.p),
        &a.y,
        &params.p,
    );
    (AffinePoint { x: x3, y: y3 }, lambda)
}

pub fn point_double(point: &AffinePoint, params: &CurveParams) -> CurvePoint {
    if point.y.is_zero() {
        return CurvePoint::Infinity;
    }
    CurvePoint::Finite(apply_double_formula(point, params).0)
}

pub fn point_add(p1: &CurvePoint, p2: &CurvePoint, params: &CurveParams) -> CurvePoint {
    match (p1, p2) {
        (CurvePoint::Infinity, _) => p2.clone(),
        (_, CurvePoint::Infinity) => p1.clone(),
        // same x means P == Q (double) or P == -Q (inverse → infinity)
        (CurvePoint::Finite(a), CurvePoint::Finite(b)) if a.x == b.x => {
            if a.y == b.y {
                point_double(a, params)
            } else {
                CurvePoint::Infinity
            }
        }
        (CurvePoint::Finite(a), CurvePoint::Finite(b)) => CurvePoint::Finite(apply_add_formula(a, b, params).0),
    }
}

pub fn scalar_mul(k: &BigUint, point: &AffinePoint, params: &CurveParams) -> CurvePoint {
    let mut result = CurvePoint::Infinity;
    let mut addend = CurvePoint::Finite(point.clone());
    let mut k = k.clone();

    while !k.is_zero() {
        if k.bit(0) {
            result = point_add(&result, &addend, params);
        }
        addend = point_add(&addend, &addend, params);
        k >>= 1usize;
    }

    result
}

// Same as point_add, but also returns the slope λ and a worked formula for display.
// The formula is None when either operand is ∞ or the result is ∞ (no slope is computed).
fn point_add_with_formula(
    p1: &CurvePoint,
    p2: &CurvePoint,
    params: &CurveParams,
) -> (CurvePoint, Option<String>, Option<String>) {
    let (a, b) = match (p1, p2) {
        (CurvePoint::Infinity, _) => return (p2.clone(), None, None),
        (_, CurvePoint::Infinity) => return (p1.clone(), None, None),
        (CurvePoint::Finite(a), CurvePoint::Finite(b)) => (a, b),
    };
    let p = &params.p;
    if a.x == b.x {
        // P == -Q (including doubling a point with y = 0) → ∞
        if a.y != b.y || a.y.is_zero() {
            return (CurvePoint::Infinity, None, None);
        }
        let (pt, lambda) = apply_double_formula(a, params);
        let formula = format!(
            "λ = (3·{x}² + {a}) / (2·{y}) mod {p} = {lambda}\nx₃ = λ² − 2·{x} mod {p} = {x3}\ny₃ = λ·({x} − x₃) − {y} mod {p} = {y3}",
            x = a.x,
            y = a.y,
            a = params.a,
            p = p,
            lambda = lambda,
            x3 = pt.x,
            y3 = pt.y
        );
        return (CurvePoint::Finite(pt), Some(lambda.to_string()), Some(formula));
    }
    let (pt, lambda) = apply_add_formula(a, b, params);
    let formula = format!(
        "λ = ({y2} − {y1}) / ({x2} − {x1}) mod {p} = {lambda}\nx₃ = λ² − {x1} − {x2} mod {p} = {x3}\ny₃ = λ·({x1} − x₃) − {y1} mod {p} = {y3}",
        x1 = a.x,
        y1 = a.y,
        x2 = b.x,
        y2 = b.y,
        p = p,
        lambda = lambda,
        x3 = pt.x,
        y3 = pt.y
    );
    (CurvePoint::Finite(pt), Some(lambda.to_string()), Some(formula))
}

// Returns (result, steps) — intended for small-parameter educational demos only
pub fn scalar_mul_with_steps(
    k: &BigUint,
    point: &AffinePoint,
    params: &CurveParams,
) -> (CurvePoint, Vec<ScalarMulStep>) {
    let mut result = CurvePoint::Infinity;
    let mut addend = CurvePoint::Finite(point.clone());
    let mut k_copy = k.clone();
    let mut steps = Vec::new();
    let mut step_num = 1u32;

    while !k_copy.is_zero() {
        let bit_set = k_copy.bit(0);
        let addend_str = point_to_str(&addend);

        let (lambda, formula) = if bit_set {
            let (new_result, lam, form) = point_add_with_formula(&result, &addend, params);
            result = new_result;
            (lam, form)
        } else {
            (None, None)
        };

        addend = point_add(&addend, &addend, params);

        steps.push(ScalarMulStep {
            step: step_num,
            bit: bit_set as u8,
            operation: if bit_set { "double + add" } else { "double" }.to_string(),
            addend_before: addend_str,
            result_after: point_to_str(&result),
            lambda,
            formula,
        });

        k_copy >>= 1usize;
        step_num += 1;
    }

    (result, steps)
}

pub fn point_to_str(p: &CurvePoint) -> String {
    match p {
        CurvePoint::Infinity => "\u{221e}".to_string(),
        CurvePoint::Finite(a) => format!("({}, {})", a.x, a.y),
    }
}
