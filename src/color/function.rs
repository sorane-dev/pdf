// SPDX-License-Identifier: MIT OR Apache-2.0

//! PDF Function evaluator: Types 0 (Sampled), 2 (Exponential Interpolation),
//! 3 (Stitching), and 4 (PostScript Calculator) (ISO 32000-1 §7.10).

use lopdf::{Dictionary, Document, Object, Stream};

use super::{
    MAX_FUNC_DEPTH, MAX_PS_FUNC_BYTES, MAX_PS_STACK, MAX_PS_STEPS, MAX_SAMPLED_FUNC_BYTES,
};
use crate::util::obj_f64;

// ---------------------------------------------------------------------------
// PDF Function evaluator: Types 0, 2, 3, and 4 (PostScript Calculator)
// ISO 32000-1 §7.10
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) enum PdfFunction {
    Sampled {
        domain: Vec<(f64, f64)>,
        range: Vec<(f64, f64)>,
        size: Vec<usize>,
        bps: u8,
        encode: Vec<(f64, f64)>,
        decode: Vec<(f64, f64)>,
        data: Vec<u8>,
    },
    Exponential {
        domain: (f64, f64),
        range: Option<Vec<(f64, f64)>>,
        c0: Vec<f64>,
        c1: Vec<f64>,
        n: f64,
    },
    Stitching {
        domain: (f64, f64),
        range: Option<Vec<(f64, f64)>>,
        functions: Vec<PdfFunction>,
        bounds: Vec<f64>,
        encode: Vec<(f64, f64)>,
    },
    PostScript {
        domain: Vec<(f64, f64)>,
        range: Vec<(f64, f64)>,
        program: Vec<PsToken>,
    },
    Composite(Vec<PdfFunction>),
}

impl PdfFunction {
    /// Parse a PDF Function object (single dict/stream or array of 1-input functions).
    pub(crate) fn parse(doc: &Document, func_obj: &Object, depth: usize) -> Option<Self> {
        if depth > MAX_FUNC_DEPTH {
            return None;
        }
        let resolved = match func_obj {
            Object::Reference(id) => doc.get_object(*id).ok()?,
            other => other,
        };
        match resolved {
            Object::Array(funcs) => {
                if funcs.is_empty() || funcs.len() > 8 {
                    return None;
                }
                let mut out = Vec::with_capacity(funcs.len());
                for f in funcs {
                    out.push(Self::parse(doc, f, depth + 1)?);
                }
                Some(Self::Composite(out))
            }
            Object::Dictionary(dict) => Self::parse_dict(doc, dict, None, depth),
            Object::Stream(stream) => Self::parse_dict(doc, &stream.dict, Some(stream), depth),
            _ => None,
        }
    }

    fn parse_dict(
        doc: &Document,
        dict: &Dictionary,
        stream: Option<&Stream>,
        depth: usize,
    ) -> Option<Self> {
        let ftype = dict
            .get_deref(b"FunctionType", doc)
            .and_then(Object::as_i64)
            .ok()?;
        let domain = parse_pairs(doc, dict, b"Domain").unwrap_or_else(|| vec![(0.0, 1.0)]);
        let range = parse_pairs(doc, dict, b"Range");

        match ftype {
            0 => {
                let s = stream?;
                let size_arr = dict
                    .get_deref(b"Size", doc)
                    .and_then(Object::as_array)
                    .ok()?;
                let mut size = Vec::with_capacity(size_arr.len());
                let mut total_samples: usize = 1;
                for item in size_arr {
                    let dim = item.as_i64().ok().filter(|&n| (2..=4096).contains(&n))? as usize;
                    total_samples = total_samples.checked_mul(dim)?;
                    size.push(dim);
                }
                if size.is_empty() || size.len() > 4 || size.len() != domain.len() {
                    return None;
                }
                let bps = dict
                    .get_deref(b"BitsPerSample", doc)
                    .and_then(Object::as_i64)
                    .ok()?;
                if bps != 8 && bps != 16 {
                    return None;
                }
                let range = range?;
                if range.is_empty() {
                    return None;
                }
                let encode = parse_pairs(doc, dict, b"Encode")
                    .filter(|v| v.len() == size.len())
                    .unwrap_or_else(|| size.iter().map(|&sz| (0.0, (sz - 1) as f64)).collect());
                let decode = parse_pairs(doc, dict, b"Decode")
                    .filter(|v| v.len() == range.len())
                    .unwrap_or_else(|| range.clone());
                let data = s
                    .decompressed_content_with_limit(MAX_SAMPLED_FUNC_BYTES)
                    .ok()?;
                let bytes_per_sample = (bps / 8) as usize;
                let needed = total_samples
                    .checked_mul(range.len())?
                    .checked_mul(bytes_per_sample)?;
                if data.len() < needed {
                    return None;
                }
                Some(Self::Sampled {
                    domain,
                    range,
                    size,
                    bps: bps as u8,
                    encode,
                    decode,
                    data,
                })
            }
            2 => {
                let n = dict.get_deref(b"N", doc).ok().and_then(obj_f64)?;
                let c0: Vec<f64> = dict
                    .get_deref(b"C0", doc)
                    .and_then(Object::as_array)
                    .ok()
                    .map(|arr| arr.iter().filter_map(obj_f64).collect())
                    .filter(|v: &Vec<f64>| !v.is_empty())
                    .unwrap_or_else(|| vec![0.0]);
                let c1: Vec<f64> = dict
                    .get_deref(b"C1", doc)
                    .and_then(Object::as_array)
                    .ok()
                    .map(|arr| arr.iter().filter_map(obj_f64).collect())
                    .filter(|v: &Vec<f64>| v.len() == c0.len())
                    .unwrap_or_else(|| vec![1.0; c0.len()]);
                Some(Self::Exponential {
                    domain: *domain.first()?,
                    range,
                    c0,
                    c1,
                    n,
                })
            }
            3 => {
                let sub_arr = dict
                    .get_deref(b"Functions", doc)
                    .and_then(Object::as_array)
                    .ok()?;
                let k = sub_arr.len();
                if k == 0 || k > 64 {
                    return None;
                }
                let mut functions = Vec::with_capacity(k);
                for f in sub_arr {
                    functions.push(Self::parse(doc, f, depth + 1)?);
                }
                let bounds: Vec<f64> = dict
                    .get_deref(b"Bounds", doc)
                    .and_then(Object::as_array)
                    .ok()?
                    .iter()
                    .filter_map(obj_f64)
                    .collect();
                let encode = parse_pairs(doc, dict, b"Encode")?;
                if bounds.len() + 1 != k || encode.len() < k {
                    return None;
                }
                Some(Self::Stitching {
                    domain: *domain.first()?,
                    range,
                    functions,
                    bounds,
                    encode,
                })
            }
            4 => {
                let s = stream?;
                let range = range?;
                if range.is_empty() {
                    return None;
                }
                let raw = s.decompressed_content_with_limit(MAX_PS_FUNC_BYTES).ok()?;
                let src = std::str::from_utf8(&raw).ok()?;
                let program = parse_ps_program(src)?;
                Some(Self::PostScript {
                    domain,
                    range,
                    program,
                })
            }
            _ => None,
        }
    }

    /// Return `true` when this function is a linear Type 2 (`N == 1.0`) ramp.
    pub(crate) fn is_linear_type2(&self) -> bool {
        matches!(self, Self::Exponential { n, .. } if (*n - 1.0).abs() < 1e-6)
    }

    /// Collect stitching boundaries mapped to `[0.0, 1.0]` for shading stop sampling.
    pub(crate) fn collect_stitching_bounds(&self, t0: f64, t1: f64, out: &mut Vec<f64>) {
        if let Self::Stitching { bounds, .. } = self {
            let span = t1 - t0;
            if span.abs() <= f64::EPSILON {
                return;
            }
            for &bv in bounds.iter().take(32) {
                let u = (bv - t0) / span;
                if (0.0..=1.0).contains(&u) {
                    out.push(u);
                }
            }
        }
    }

    /// Evaluate the function on `inputs` into caller-provided buffer `out`,
    /// returning the number of output values written.
    pub(crate) fn eval_into(&self, inputs: &[f64], out: &mut [f64]) -> Option<usize> {
        if inputs.iter().any(|x| !x.is_finite()) {
            return None;
        }
        match self {
            Self::Composite(funcs) => {
                let mut written = 0usize;
                for f in funcs {
                    let n = f.eval_into(inputs, out.get_mut(written..)?)?;
                    written += n;
                }
                Some(written)
            }
            Self::Sampled {
                domain,
                range,
                size,
                bps,
                encode,
                decode,
                data,
            } => eval_sampled_into(domain, range, size, *bps, encode, decode, data, inputs, out),
            Self::Exponential {
                domain,
                range,
                c0,
                c1,
                n,
            } => {
                let len = c0.len();
                let dst = out.get_mut(..len)?;
                let x = inputs
                    .first()?
                    .clamp(domain.0.min(domain.1), domain.0.max(domain.1));
                let t = x.clamp(0.0, 1.0).powf(*n);
                for (slot, (&a, &b)) in dst.iter_mut().zip(c0.iter().zip(c1.iter())) {
                    *slot = a + t * (b - a);
                }
                clamp_range_in_place(dst, range.as_deref());
                Some(len)
            }
            Self::Stitching {
                domain,
                range,
                functions,
                bounds,
                encode,
            } => {
                let x = inputs
                    .first()?
                    .clamp(domain.0.min(domain.1), domain.0.max(domain.1));
                let k = functions.len();
                let mut seg = k - 1;
                for (i, &b) in bounds.iter().enumerate() {
                    if x < b {
                        seg = i;
                        break;
                    }
                }
                let seg_lo = if seg == 0 { domain.0 } else { bounds[seg - 1] };
                let seg_hi = if seg + 1 == k { domain.1 } else { bounds[seg] };
                let (enc_lo, enc_hi) = encode[seg];
                let sub_x = if (seg_hi - seg_lo).abs() > f64::EPSILON {
                    enc_lo + ((x - seg_lo) / (seg_hi - seg_lo)) * (enc_hi - enc_lo)
                } else {
                    enc_lo
                };
                let n = functions[seg].eval_into(&[sub_x], out)?;
                clamp_range_in_place(&mut out[..n], range.as_deref());
                Some(n)
            }
            Self::PostScript {
                domain,
                range,
                program,
            } => {
                if inputs.len() < domain.len() || out.len() < range.len() {
                    return None;
                }
                let mut stack = PsStack::new();
                for (&x, &(d0, d1)) in inputs.iter().zip(domain.iter()) {
                    stack.push(PsVal::Num(x.clamp(d0.min(d1), d0.max(d1))))?;
                }
                let mut steps = 0usize;
                exec_ps_tokens(program, &mut stack, &mut steps)?;
                if stack.len() < range.len() {
                    return None;
                }
                let start = stack.len() - range.len();
                for (i, val) in stack.as_slice()[start..].iter().enumerate() {
                    let n = val.as_num()?;
                    let (r0, r1) = range[i];
                    out[i] = n.clamp(r0.min(r1), r0.max(r1));
                }
                Some(range.len())
            }
        }
    }
}

fn clamp_range_in_place(vals: &mut [f64], range: Option<&[(f64, f64)]>) {
    if let Some(r) = range
        && r.len() == vals.len()
    {
        for (v, &(lo, hi)) in vals.iter_mut().zip(r.iter()) {
            *v = v.clamp(lo.min(hi), lo.max(hi));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_sampled_into(
    domain: &[(f64, f64)],
    range: &[(f64, f64)],
    size: &[usize],
    bps: u8,
    encode: &[(f64, f64)],
    decode: &[(f64, f64)],
    data: &[u8],
    inputs: &[f64],
    out: &mut [f64],
) -> Option<usize> {
    let dims = size.len();
    let channels = range.len();
    if inputs.len() < dims || out.len() < channels {
        return None;
    }
    let bytes_per_sample = usize::from(bps / 8);
    let max_sample = if bps == 8 { 255.0 } else { 65_535.0 };

    let mut idx0 = [0usize; 4];
    let mut idx1 = [0usize; 4];
    let mut frac = [0.0f64; 4];
    for d in 0..dims {
        let (d0, d1) = domain[d];
        let x = inputs[d].clamp(d0.min(d1), d0.max(d1));
        let denom = if (d1 - d0).abs() > f64::EPSILON {
            d1 - d0
        } else {
            1.0
        };
        let (e0, e1) = encode[d];
        let e = (e0 + ((x - d0) / denom) * (e1 - e0)).clamp(0.0, (size[d] - 1) as f64);
        idx0[d] = (e.floor() as usize).min(size[d] - 1);
        idx1[d] = (e.ceil() as usize).min(size[d] - 1);
        frac[d] = e - idx0[d] as f64;
    }

    // Stride for dimension d in PDF sampled function layout (first dimension varies fastest)
    let mut strides = [1usize; 4];
    for d in 1..dims {
        strides[d] = strides[d - 1] * size[d - 1];
    }

    let corners = 1usize << dims;
    let dst = &mut out[..channels];
    dst.fill(0.0);
    for mask in 0..corners {
        let mut weight = 1.0f64;
        let mut flat_idx = 0usize;
        for d in 0..dims {
            if (mask & (1 << d)) != 0 {
                weight *= frac[d];
                flat_idx += idx1[d] * strides[d];
            } else {
                weight *= 1.0 - frac[d];
                flat_idx += idx0[d] * strides[d];
            }
        }
        if weight == 0.0 {
            continue;
        }
        for (ch, acc) in dst.iter_mut().enumerate() {
            let offset = (flat_idx * channels + ch) * bytes_per_sample;
            let raw_val = if bps == 8 {
                f64::from(*data.get(offset)?)
            } else {
                f64::from(u16::from_be_bytes([
                    *data.get(offset)?,
                    *data.get(offset + 1)?,
                ]))
            };
            let (dec0, dec1) = decode[ch];
            let val = dec0 + (raw_val / max_sample) * (dec1 - dec0);
            *acc += weight * val;
        }
    }
    clamp_range_in_place(dst, Some(range));
    Some(channels)
}

// ---------------------------------------------------------------------------
// PostScript Calculator Function (Type 4) tokenizer & bounded VM
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PsOp {
    If,
    IfElse,
    Abs,
    Add,
    Sub,
    Mul,
    Div,
    Idiv,
    Mod,
    Neg,
    Ceiling,
    Floor,
    Round,
    Truncate,
    Cvr,
    Sqrt,
    Exp,
    Ln,
    Log,
    Sin,
    Cos,
    Atan,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    And,
    Or,
    Xor,
    Not,
    Bitshift,
    Pop,
    Dup,
    Exch,
    Copy,
    Index,
    Roll,
}

impl PsOp {
    fn parse(word: &str) -> Option<Self> {
        Some(match word {
            "if" => Self::If,
            "ifelse" => Self::IfElse,
            "abs" => Self::Abs,
            "add" => Self::Add,
            "sub" => Self::Sub,
            "mul" => Self::Mul,
            "div" => Self::Div,
            "idiv" => Self::Idiv,
            "mod" => Self::Mod,
            "neg" => Self::Neg,
            "ceiling" => Self::Ceiling,
            "floor" => Self::Floor,
            "round" => Self::Round,
            "truncate" | "cvi" => Self::Truncate,
            "cvr" => Self::Cvr,
            "sqrt" => Self::Sqrt,
            "exp" => Self::Exp,
            "ln" => Self::Ln,
            "log" => Self::Log,
            "sin" => Self::Sin,
            "cos" => Self::Cos,
            "atan" => Self::Atan,
            "eq" => Self::Eq,
            "ne" => Self::Ne,
            "gt" => Self::Gt,
            "ge" => Self::Ge,
            "lt" => Self::Lt,
            "le" => Self::Le,
            "and" => Self::And,
            "or" => Self::Or,
            "xor" => Self::Xor,
            "not" => Self::Not,
            "bitshift" => Self::Bitshift,
            "pop" => Self::Pop,
            "dup" => Self::Dup,
            "exch" => Self::Exch,
            "copy" => Self::Copy,
            "index" => Self::Index,
            "roll" => Self::Roll,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) enum PsToken {
    Num(f64),
    Bool(bool),
    Op(PsOp),
    Proc(Vec<PsToken>),
}

#[derive(Debug, Clone, Copy)]
enum PsVal {
    Num(f64),
    Bool(bool),
}

impl PsVal {
    fn as_num(self) -> Option<f64> {
        match self {
            Self::Num(n) => Some(n),
            Self::Bool(_) => None,
        }
    }
    fn as_bool(self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(b),
            Self::Num(_) => None,
        }
    }
}

struct PsStack {
    data: [PsVal; MAX_PS_STACK],
    len: usize,
}

impl PsStack {
    fn new() -> Self {
        Self {
            data: [PsVal::Num(0.0); MAX_PS_STACK],
            len: 0,
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn as_slice(&self) -> &[PsVal] {
        &self.data[..self.len]
    }

    fn push(&mut self, val: PsVal) -> Option<()> {
        if self.len >= MAX_PS_STACK {
            return None;
        }
        self.data[self.len] = val;
        self.len += 1;
        Some(())
    }

    fn pop(&mut self) -> Option<PsVal> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        Some(self.data[self.len])
    }

    fn last(&self) -> Option<PsVal> {
        if self.len == 0 {
            None
        } else {
            Some(self.data[self.len - 1])
        }
    }
}

fn parse_ps_program(src: &str) -> Option<Vec<PsToken>> {
    let bytes = src.as_bytes();
    let mut pos = 0usize;
    skip_ps_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return None;
    }
    pos += 1;
    let tokens = parse_ps_proc(bytes, &mut pos, 0)?;
    Some(tokens)
}

fn parse_ps_proc(bytes: &[u8], pos: &mut usize, depth: usize) -> Option<Vec<PsToken>> {
    if depth > 8 {
        return None;
    }
    let mut out = Vec::new();
    while *pos < bytes.len() {
        skip_ps_ws(bytes, pos);
        if *pos >= bytes.len() {
            break;
        }
        match bytes[*pos] {
            b'}' => {
                *pos += 1;
                return Some(out);
            }
            b'{' => {
                *pos += 1;
                out.push(PsToken::Proc(parse_ps_proc(bytes, pos, depth + 1)?));
            }
            _ => {
                let start = *pos;
                while *pos < bytes.len()
                    && !bytes[*pos].is_ascii_whitespace()
                    && !matches!(bytes[*pos], b'{' | b'}' | b'%')
                {
                    *pos += 1;
                }
                let word = std::str::from_utf8(&bytes[start..*pos]).ok()?;
                if word == "true" {
                    out.push(PsToken::Bool(true));
                } else if word == "false" {
                    out.push(PsToken::Bool(false));
                } else if let Ok(n) = word.parse::<f64>()
                    && n.is_finite()
                {
                    out.push(PsToken::Num(n));
                } else {
                    out.push(PsToken::Op(PsOp::parse(word)?));
                }
            }
        }
        if out.len() > 2048 {
            return None;
        }
    }
    Some(out)
}

fn skip_ps_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() {
        if bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        } else if bytes[*pos] == b'%' {
            while *pos < bytes.len() && bytes[*pos] != b'\n' && bytes[*pos] != b'\r' {
                *pos += 1;
            }
        } else {
            break;
        }
    }
}

fn exec_ps_tokens(tokens: &[PsToken], stack: &mut PsStack, steps: &mut usize) -> Option<()> {
    let mut i = 0usize;
    while i < tokens.len() {
        *steps += 1;
        if *steps > MAX_PS_STEPS {
            return None;
        }
        match &tokens[i] {
            PsToken::Num(n) => stack.push(PsVal::Num(*n))?,
            PsToken::Bool(b) => stack.push(PsVal::Bool(*b))?,
            PsToken::Proc(p1) => {
                // Procedures in Type 4 PS functions are only used with `if` or `ifelse`.
                if matches!(tokens.get(i + 1), Some(PsToken::Op(PsOp::If))) {
                    let cond = stack.pop()?.as_bool()?;
                    i += 2;
                    if cond {
                        exec_ps_tokens(p1, stack, steps)?;
                    }
                    continue;
                }
                if let (Some(PsToken::Proc(p2)), Some(PsToken::Op(PsOp::IfElse))) =
                    (tokens.get(i + 1), tokens.get(i + 2))
                {
                    let cond = stack.pop()?.as_bool()?;
                    i += 3;
                    if cond {
                        exec_ps_tokens(p1, stack, steps)?;
                    } else {
                        exec_ps_tokens(p2, stack, steps)?;
                    }
                    continue;
                }
                return None;
            }
            PsToken::Op(op) => exec_ps_op(*op, stack)?,
        }
        i += 1;
    }
    Some(())
}

fn exec_ps_op(op: PsOp, stack: &mut PsStack) -> Option<()> {
    match op {
        // Arithmetic
        PsOp::Abs => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.abs()))?;
        }
        PsOp::Add => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a + b))?;
        }
        PsOp::Sub => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a - b))?;
        }
        PsOp::Mul => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a * b))?;
        }
        PsOp::Div => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            if b == 0.0 {
                return None;
            }
            stack.push(PsVal::Num(a / b))?;
        }
        PsOp::Idiv => {
            let b = stack.pop()?.as_num()? as i64;
            let a = stack.pop()?.as_num()? as i64;
            let q = a.checked_div(b)?;
            stack.push(PsVal::Num(q as f64))?;
        }
        PsOp::Mod => {
            let b = stack.pop()?.as_num()? as i64;
            let a = stack.pop()?.as_num()? as i64;
            let r = a.checked_rem(b)?;
            stack.push(PsVal::Num(r as f64))?;
        }
        PsOp::Neg => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(-a))?;
        }
        PsOp::Ceiling => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.ceil()))?;
        }
        PsOp::Floor => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.floor()))?;
        }
        PsOp::Round => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num((a + 0.5).floor()))?;
        }
        PsOp::Truncate => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.trunc()))?;
        }
        PsOp::Cvr => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a))?;
        }
        PsOp::Sqrt => {
            let a = stack.pop()?.as_num()?;
            if a < 0.0 {
                return None;
            }
            stack.push(PsVal::Num(a.sqrt()))?;
        }
        PsOp::Exp => {
            let exp = stack.pop()?.as_num()?;
            let base = stack.pop()?.as_num()?;
            let v = base.powf(exp);
            if !v.is_finite() {
                return None;
            }
            stack.push(PsVal::Num(v))?;
        }
        PsOp::Ln => {
            let a = stack.pop()?.as_num()?;
            if a <= 0.0 {
                return None;
            }
            stack.push(PsVal::Num(a.ln()))?;
        }
        PsOp::Log => {
            let a = stack.pop()?.as_num()?;
            if a <= 0.0 {
                return None;
            }
            stack.push(PsVal::Num(a.log10()))?;
        }
        PsOp::Sin => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.to_radians().sin()))?;
        }
        PsOp::Cos => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.to_radians().cos()))?;
        }
        PsOp::Atan => {
            let den = stack.pop()?.as_num()?;
            let num = stack.pop()?.as_num()?;
            let deg = num.atan2(den).to_degrees().rem_euclid(360.0);
            stack.push(PsVal::Num(deg))?;
        }
        // Relational & Boolean
        PsOp::Eq => {
            let b = stack.pop()?;
            let a = stack.pop()?;
            let eq = match (a, b) {
                (PsVal::Num(x), PsVal::Num(y)) => (x - y).abs() <= f64::EPSILON,
                (PsVal::Bool(x), PsVal::Bool(y)) => x == y,
                _ => false,
            };
            stack.push(PsVal::Bool(eq))?;
        }
        PsOp::Ne => {
            let b = stack.pop()?;
            let a = stack.pop()?;
            let ne = match (a, b) {
                (PsVal::Num(x), PsVal::Num(y)) => (x - y).abs() > f64::EPSILON,
                (PsVal::Bool(x), PsVal::Bool(y)) => x != y,
                _ => true,
            };
            stack.push(PsVal::Bool(ne))?;
        }
        PsOp::Gt => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Bool(a > b))?;
        }
        PsOp::Ge => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Bool(a >= b))?;
        }
        PsOp::Lt => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Bool(a < b))?;
        }
        PsOp::Le => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Bool(a <= b))?;
        }
        PsOp::And => match (stack.pop()?, stack.pop()?) {
            (PsVal::Bool(b), PsVal::Bool(a)) => stack.push(PsVal::Bool(a && b))?,
            (PsVal::Num(b), PsVal::Num(a)) => {
                stack.push(PsVal::Num(((a as i64) & (b as i64)) as f64))?
            }
            _ => return None,
        },
        PsOp::Or => match (stack.pop()?, stack.pop()?) {
            (PsVal::Bool(b), PsVal::Bool(a)) => stack.push(PsVal::Bool(a || b))?,
            (PsVal::Num(b), PsVal::Num(a)) => {
                stack.push(PsVal::Num(((a as i64) | (b as i64)) as f64))?
            }
            _ => return None,
        },
        PsOp::Xor => match (stack.pop()?, stack.pop()?) {
            (PsVal::Bool(b), PsVal::Bool(a)) => stack.push(PsVal::Bool(a ^ b))?,
            (PsVal::Num(b), PsVal::Num(a)) => {
                stack.push(PsVal::Num(((a as i64) ^ (b as i64)) as f64))?
            }
            _ => return None,
        },
        PsOp::Not => match stack.pop()? {
            PsVal::Bool(a) => stack.push(PsVal::Bool(!a))?,
            PsVal::Num(a) => stack.push(PsVal::Num((!(a as i64)) as f64))?,
        },
        PsOp::Bitshift => {
            let shift = stack.pop()?.as_num()? as i32;
            let a = stack.pop()?.as_num()? as i64;
            let res = if shift >= 0 {
                a.wrapping_shl((shift as u32).min(63))
            } else {
                ((a as u64).wrapping_shr(shift.unsigned_abs().min(63))) as i64
            };
            stack.push(PsVal::Num(res as f64))?;
        }
        // Stack manipulation
        PsOp::Pop => {
            stack.pop()?;
        }
        PsOp::Dup => {
            let top = stack.last()?;
            stack.push(top)?;
        }
        PsOp::Exch => {
            let b = stack.pop()?;
            let a = stack.pop()?;
            stack.push(b)?;
            stack.push(a)?;
        }
        PsOp::Copy => {
            let n = stack.pop()?.as_num()? as isize;
            if n < 0 || (n as usize) > stack.len() || stack.len() + (n as usize) > MAX_PS_STACK {
                return None;
            }
            let n = n as usize;
            let start = stack.len() - n;
            for offset in 0..n {
                let val = stack.data[start + offset];
                stack.push(val)?;
            }
        }
        PsOp::Index => {
            let n = stack.pop()?.as_num()? as isize;
            if n < 0 || (n as usize) >= stack.len() {
                return None;
            }
            let idx = stack.len() - 1 - n as usize;
            let val = stack.data[idx];
            stack.push(val)?;
        }
        PsOp::Roll => {
            let j = stack.pop()?.as_num()? as isize;
            let n = stack.pop()?.as_num()? as isize;
            if n < 0 || (n as usize) > stack.len() {
                return None;
            }
            let n = n as usize;
            if n > 1 {
                let start = stack.len() - n;
                let shift = j.rem_euclid(n as isize) as usize;
                stack.data[start..stack.len].rotate_right(shift);
            }
        }
        PsOp::If | PsOp::IfElse => return None,
    }
    Some(())
}

fn parse_pairs(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<Vec<(f64, f64)>> {
    let arr = dict.get_deref(key, doc).and_then(Object::as_array).ok()?;
    let vals: Vec<f64> = arr.iter().filter_map(obj_f64).collect();
    if vals.len() < 2 || !vals.len().is_multiple_of(2) {
        return None;
    }
    Some(
        vals.as_chunks::<2>()
            .0
            .iter()
            .map(|&[a, b]| (a, b))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ps_arithmetic_extremes_never_panic() {
        // PostScript idiv/mod on i64::MIN / -1 and bitshift on i32::MIN must not panic
        let mut st = PsStack::new();
        st.push(PsVal::Num(-1e30));
        st.push(PsVal::Num(-1.0));
        assert!(exec_ps_op(PsOp::Idiv, &mut st).is_none());
        let mut st = PsStack::new();
        st.push(PsVal::Num(-1e30));
        st.push(PsVal::Num(-1.0));
        assert!(exec_ps_op(PsOp::Mod, &mut st).is_none());
        let mut st = PsStack::new();
        st.push(PsVal::Num(12345.0));
        st.push(PsVal::Num(-1e20));
        assert!(exec_ps_op(PsOp::Bitshift, &mut st).is_some());
    }
}
