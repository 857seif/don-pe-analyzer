//! "Reverse engineering it": a front-end for a locally installed RetDec
//! decompiler (the user's own tool, merged into Don). RetDec decompiles
//! statically: it reads the file, it never runs it.
pub mod cli;
pub mod core;
