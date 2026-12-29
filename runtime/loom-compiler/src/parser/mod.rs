//! Pure `#![no_std]` `.loom` DSL parser, typed AST, and OpenCL C lowering frontend.

mod opencl;
mod parse;

pub use opencl::{kernel_op_and_layout, lower_kernel_to_opencl};
pub use parse::parse_loom_source;

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomModule {
    pub name: String,
    pub extern_fns: Vec<LoomExternFn>,
    pub kernels: Vec<LoomKernelFn>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomExternFn {
    pub name: String,
    pub params: Vec<LoomParam>,
    pub ret_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomParam {
    pub name: String,
    pub addr_space: Option<String>, // e.g. Some("global")
    pub is_ptr: bool,
    pub is_mut: bool,
    pub base_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomKernelFn {
    pub name: String,
    pub targets: Vec<String>,
    pub params: Vec<LoomParam>,
    pub body: Vec<LoomStmt>,
}

/// Convenience alias for `LoomKernelFn`.
pub type LoomKernel = LoomKernelFn;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoomStmt {
    Let {
        name: String,
        expr: String,
    },
    LetTyped {
        name: String,
        ty: String,
        expr: String,
    },
    Assign {
        name: String,
        expr: String,
    },
    If {
        cond: String,
        body: Vec<LoomStmt>,
    },
    IfElse {
        cond: String,
        then_body: Vec<LoomStmt>,
        else_body: Vec<LoomStmt>,
    },
    IndexAssign {
        target: String,
        index: String,
        value: String,
    },
}
