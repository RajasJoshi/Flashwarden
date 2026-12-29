// SPDX-License-Identifier: Apache-2.0
//! Flashwarden: firmware SBOM and security tooling for microcontrollers.
//!
//! It writes SPDX 3.0.1 SBOMs from the build itself (STM32CubeIDE managed
//! builds, Zephyr, Make and CMake), using the linker map and the compiler's
//! dependency files as evidence, and checks a project's code with `check`.
//! Linux images built with Yocto, Buildroot or OpenWrt are read from what
//! their build systems write ([`linux`], [`openwrt`]), and the parts of a
//! product can be merged into one SBOM ([`merge`]).
//! It can also write the SBOM as CycloneDX 1.6, look up known
//! vulnerabilities of its components and write VEX statements ([`vulns`]).
//!
//! The command line is a thin layer over this library. For programs and a
//! GUI, [`api`] runs the same commands and returns their results as JSON.

pub mod api;
pub mod build;
pub mod check;
pub mod commands;
pub mod compiledb;
pub mod crates;
pub mod cubeide;
pub mod cyclonedx;
pub mod fingerprints;
pub mod gnu;
pub mod identify;
pub mod kernel;
pub mod libraries;
pub mod linux;
pub mod merge;
pub mod openwrt;
pub mod quality;
pub mod scan;
pub mod settings;
pub mod spdx3;
pub mod supplier;
pub mod upstream;
pub mod util;
pub mod validate;
pub mod vulns;
pub mod yaml;
pub mod yocto_spdx;
pub mod zephyr;

use std::fmt;
use std::path::Path;

/// This version of Flashwarden.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Where the project lives; also the base of the SBOM's build type.
pub const HOMEPAGE: &str = "https://github.com/RajasJoshi/flashwarden";

/// Why a command could not run. The text is what the command line prints.
#[derive(Debug)]
pub enum Error {
    Msg(String),
    Io(String, std::io::Error),
    Yaml(String),
    /// A required key is missing.
    Key(String),
}

impl Error {
    pub fn msg(text: impl Into<String>) -> Error {
        Error::Msg(text.into())
    }
    pub fn io(path: &Path, error: std::io::Error) -> Error {
        Error::Io(path.display().to_string(), error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::Msg(m) => write!(f, "{m}"),
            Error::Io(path, e) => write!(f, "{path}: {e}"),
            Error::Yaml(m) => write!(f, "{m}"),
            Error::Key(k) => write!(f, "'{k}'"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
