#![forbid(unsafe_code)]

//! Product integration boundary.
//!
//! Arcum Terminal V4 is the first intended product. Its tree is UNLICENSED
//! and is not imported. This crate has no terminal session, filesystem, or
//! command behavior. `attach` refuses.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Product {
    TerminalV4,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProductError {
    AuthorityMissing,
    SourceNotImported,
}

pub fn attach(product: Product, application_authority: bool) -> Result<(), ProductError> {
    let _ = product;
    if !application_authority {
        return Err(ProductError::AuthorityMissing);
    }
    Err(ProductError::SourceNotImported)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_source_is_not_imported() {
        assert_eq!(
            attach(Product::TerminalV4, false),
            Err(ProductError::AuthorityMissing)
        );
        assert_eq!(
            attach(Product::TerminalV4, true),
            Err(ProductError::SourceNotImported)
        );
    }
}
