//! `.loom` DSL tokenizer and AST parser.

use super::{LoomExternFn, LoomKernelFn, LoomModule, LoomParam, LoomStmt};
use crate::code_object::LoomCompileError;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Parses a `.loom` source module (such as `runtime/sdk/loom/dinoforge.loom`) into a typed AST.
pub fn parse_loom_source(src: &str) -> Result<LoomModule, LoomCompileError> {
    // Strip `//` line comments cleanly
    let mut cleaned = String::with_capacity(src.len());
    for line in src.lines() {
        let code = match line.find("//") {
            Some(idx) => &line[..idx],
            None => line,
        };
        cleaned.push_str(code);
        cleaned.push('\n');
    }

    let mut module_name = String::from("anonymous");
    let mut extern_fns = Vec::new();
    let mut kernels = Vec::new();

    let mut cursor = cleaned.as_str();
    while !cursor.trim().is_empty() {
        cursor = cursor.trim_start();
        if let Some(rest) = cursor.strip_prefix("module")
            && rest.chars().next().is_some_and(|c| c.is_whitespace())
        {
            let semi = rest
                .find(';')
                .ok_or_else(|| LoomCompileError::new("expected ';' after module declaration"))?;
            module_name = rest[..semi].trim().to_string();
            cursor = &rest[semi + 1..];
        } else if let Some(rest) = cursor.strip_prefix("extern")
            && rest.chars().next().is_some_and(|c| c.is_whitespace())
        {
            let open = rest
                .find('{')
                .ok_or_else(|| LoomCompileError::new("expected '{' in extern block"))?;
            let (block_body, after) = extract_brace_block(&rest[open..])?;
            for stmt in block_body.split(';') {
                let s = stmt.trim();
                if s.is_empty() {
                    continue;
                }
                if let Some(ext_fn) = parse_extern_fn_decl(s)? {
                    extern_fns.push(ext_fn);
                }
            }
            cursor = after;
        } else if let Some(rest) = cursor.strip_prefix("@kernel") {
            let rest = rest.trim_start();
            let (targets, after_attr) = if let Some(after_lparen) = rest.strip_prefix('(') {
                let close = after_lparen
                    .find(')')
                    .ok_or_else(|| LoomCompileError::new("unclosed @kernel(...) attribute"))?;
                let attr_inner = &after_lparen[..close];
                let targets = parse_kernel_targets(attr_inner);
                (targets, &after_lparen[close + 1..])
            } else {
                (Vec::new(), rest)
            };

            let after_attr = after_attr.trim_start();
            let after_fn = after_attr
                .strip_prefix("fn")
                .filter(|r| r.chars().next().is_some_and(|c| c.is_whitespace()))
                .ok_or_else(|| LoomCompileError::new("expected 'fn' after @kernel attribute"))?;
            let open_brace = after_fn
                .find('{')
                .ok_or_else(|| LoomCompileError::new("expected '{' starting @kernel function body"))?;
            let sig = after_fn[..open_brace].trim();
            let (body_str, after_body) = extract_brace_block(&after_fn[open_brace..])?;
            let (fn_name, params, _) = parse_fn_signature(sig)?;
            let body = parse_loom_stmts(body_str)?;

            kernels.push(LoomKernelFn {
                name: fn_name,
                targets,
                params,
                body,
            });
            cursor = after_body;
        } else {
            // Skip unknown top-level line/statement gracefully
            if let Some(nl) = cursor.find('\n') {
                cursor = &cursor[nl + 1..];
            } else {
                break;
            }
        }
    }

    Ok(LoomModule {
        name: module_name,
        extern_fns,
        kernels,
    })
}

fn extract_brace_block(s: &str) -> Result<(&str, &str), LoomCompileError> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'{') {
        return Err(LoomCompileError::new("expected '{'"));
    }
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok((&s[1..i], &s[i + 1..]));
                }
            }
            _ => {}
        }
    }
    Err(LoomCompileError::new("unclosed '{' block in .loom source"))
}

fn parse_kernel_targets(attr_inner: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let Some(lbracket) = attr_inner.find('[') else {
        return targets;
    };
    let Some(rbracket) = attr_inner[lbracket + 1..].find(']') else {
        return targets;
    };
    let list = &attr_inner[lbracket + 1..lbracket + 1 + rbracket];
    for item in list.split(',') {
        let t = item.trim().trim_matches('"').trim_matches('\'');
        if !t.is_empty() {
            targets.push(t.to_string());
        }
    }
    targets
}

fn parse_extern_fn_decl(decl: &str) -> Result<Option<LoomExternFn>, LoomCompileError> {
    let trimmed = decl.trim();
    let Some(rest) = trimmed.strip_prefix("fn") else {
        return Ok(None);
    };
    if !rest.chars().next().is_some_and(|c| c.is_whitespace()) {
        return Ok(None);
    }
    let (name, params, ret_type) = parse_fn_signature(rest.trim())?;
    Ok(Some(LoomExternFn {
        name,
        params,
        ret_type,
    }))
}

#[allow(clippy::type_complexity)]
fn parse_fn_signature(sig: &str) -> Result<(String, Vec<LoomParam>, Option<String>), LoomCompileError> {
    let lparen = sig
        .find('(')
        .ok_or_else(|| LoomCompileError::new(format!("missing '(' in function signature: {sig}")))?;
    let rparen = sig
        .rfind(')')
        .ok_or_else(|| LoomCompileError::new(format!("missing ')' in function signature: {sig}")))?;
    if rparen < lparen {
        return Err(LoomCompileError::new(format!(
            "malformed parameter list in signature: {sig}"
        )));
    }
    let name = sig[..lparen].trim().to_string();
    let param_str = sig[lparen + 1..rparen].trim();
    let mut params = Vec::new();
    if !param_str.is_empty() {
        for raw_param in param_str.split(',') {
            let p = raw_param.trim();
            if p.is_empty() {
                continue;
            }
            let (pname, pty) = p.split_once(':').ok_or_else(|| {
                LoomCompileError::new(format!("expected 'name: type' in param '{p}'"))
            })?;
            params.push(parse_loom_param(pname.trim(), pty.trim()));
        }
    }
    let ret_part = sig[rparen + 1..].trim();
    let ret_type = ret_part
        .strip_prefix("->")
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty());

    Ok((name, params, ret_type))
}

fn parse_loom_param(name: &str, raw_ty: &str) -> LoomParam {
    let mut ty = raw_ty.trim();
    let addr_space = if let Some(rest) = ty.strip_prefix("global")
        && rest.chars().next().is_some_and(|c| c.is_whitespace())
    {
        ty = rest.trim();
        Some("global".to_string())
    } else if let Some(rest) = ty.strip_prefix("local")
        && rest.chars().next().is_some_and(|c| c.is_whitespace())
    {
        ty = rest.trim();
        Some("local".to_string())
    } else {
        None
    };

    let (is_ptr, is_mut, base_type) = if let Some(rest) = ty.strip_prefix("*mut") {
        (true, true, rest.trim().to_string())
    } else if let Some(rest) = ty.strip_prefix("*const") {
        (true, false, rest.trim().to_string())
    } else if let Some(rest) = ty.strip_prefix('*') {
        (true, true, rest.trim().to_string())
    } else {
        (false, false, ty.to_string())
    };

    LoomParam {
        name: name.to_string(),
        addr_space,
        is_ptr,
        is_mut,
        base_type,
    }
}

fn parse_loom_stmts(mut s: &str) -> Result<Vec<LoomStmt>, LoomCompileError> {
    let mut stmts = Vec::new();
    while !s.trim().is_empty() {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("let")
            && rest.chars().next().is_some_and(|c| c.is_whitespace())
        {
            let semi = rest
                .find(';')
                .ok_or_else(|| LoomCompileError::new("missing ';' in let statement"))?;
            let decl = rest[..semi].trim();
            let (lhs, rhs) = decl.split_once('=').ok_or_else(|| {
                LoomCompileError::new(format!("missing '=' in let statement: {decl}"))
            })?;
            let clean_lhs = lhs.trim().trim_start_matches("mut ").trim();
            if let Some((vname, vty)) = clean_lhs.split_once(':') {
                stmts.push(LoomStmt::LetTyped {
                    name: vname.trim().to_string(),
                    ty: vty.trim().to_string(),
                    expr: rhs.trim().to_string(),
                });
            } else {
                stmts.push(LoomStmt::Let {
                    name: clean_lhs.to_string(),
                    expr: rhs.trim().to_string(),
                });
            }
            s = &rest[semi + 1..];
        } else if let Some(rest) = s.strip_prefix("if")
            && rest
                .chars()
                .next()
                .is_some_and(|c| c.is_whitespace() || c == '(')
        {
            let open = rest
                .find('{')
                .ok_or_else(|| LoomCompileError::new("missing '{' in if statement"))?;
            let cond = rest[..open].trim().to_string();
            let (inner, mut after) = extract_brace_block(&rest[open..])?;
            let then_body = parse_loom_stmts(inner)?;
            let after_ws = after.trim_start();
            if let Some(after_else) = after_ws.strip_prefix("else")
                && after_else
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_whitespace() || c == '{')
            {
                let after_else = after_else.trim_start();
                if let Some(else_if_rest) = after_else.strip_prefix("if")
                    && else_if_rest
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_whitespace() || c == '(')
                {
                    let nested_open = else_if_rest
                        .find('{')
                        .ok_or_else(|| LoomCompileError::new("missing '{' in else if"))?;
                    // Parse `else if ...` recursively by leaving `if ...` at start of slice
                    let mut depth = 0usize;
                    let bytes = after_else.as_bytes();
                    let mut end_idx = None;
                    let mut idx = after_else.find('{').unwrap_or(nested_open);
                    while idx < bytes.len() {
                        match bytes[idx] {
                            b'{' => depth += 1,
                            b'}' => {
                                depth -= 1;
                                if depth == 0 {
                                    // Check if chained `else` follows
                                    let tail = after_else[idx + 1..].trim_start();
                                    if tail.starts_with("else") {
                                        idx += 1;
                                        if let Some(next_open) = after_else[idx..].find('{') {
                                            idx += next_open;
                                            continue;
                                        }
                                    }
                                    end_idx = Some(idx + 1);
                                    break;
                                }
                            }
                            _ => {}
                        }
                        idx += 1;
                    }
                    let end = end_idx
                        .ok_or_else(|| LoomCompileError::new("unclosed else-if chain"))?;
                    let else_body = parse_loom_stmts(&after_else[..end])?;
                    stmts.push(LoomStmt::IfElse {
                        cond,
                        then_body,
                        else_body,
                    });
                    after = &after_else[end..];
                } else {
                    let else_open = after_else
                        .find('{')
                        .ok_or_else(|| LoomCompileError::new("missing '{' in else block"))?;
                    let (else_inner, after_else_block) =
                        extract_brace_block(&after_else[else_open..])?;
                    let else_body = parse_loom_stmts(else_inner)?;
                    stmts.push(LoomStmt::IfElse {
                        cond,
                        then_body,
                        else_body,
                    });
                    after = after_else_block;
                }
            } else {
                stmts.push(LoomStmt::If {
                    cond,
                    body: then_body,
                });
            }
            s = after;
        } else {
            let semi = s
                .find(';')
                .ok_or_else(|| LoomCompileError::new(format!("missing ';' in statement: {s}")))?;
            let line = s[..semi].trim();
            if let Some((lhs, rhs)) = line.split_once('=') {
                if let Some(lb) = lhs.find('[')
                    && let Some(rb) = lhs.rfind(']')
                {
                    let target = lhs[..lb].trim().to_string();
                    let index = lhs[lb + 1..rb].trim().to_string();
                    let value = rhs.trim().to_string();
                    stmts.push(LoomStmt::IndexAssign {
                        target,
                        index,
                        value,
                    });
                } else {
                    stmts.push(LoomStmt::Assign {
                        name: lhs.trim().to_string(),
                        expr: rhs.trim().to_string(),
                    });
                }
            }
            s = &s[semi + 1..];
        }
    }
    Ok(stmts)
}
