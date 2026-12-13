use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub struct CarrierError {
    pub carrier: &'static str,
    pub op: &'static str,
    pub interface: Option<String>,
    pub address: Option<String>,
    pub cause: String,
}

impl CarrierError {
    pub fn new(carrier: &'static str, op: &'static str, cause: impl Into<String>) -> Self {
        Self {
            carrier,
            op,
            interface: None,
            address: None,
            cause: cause.into(),
        }
    }
    pub fn with_interface(mut self, iface: impl Into<String>) -> Self {
        self.interface = Some(iface.into());
        self
    }
    pub fn with_address(mut self, addr: impl Into<String>) -> Self {
        self.address = Some(addr.into());
        self
    }
}

impl fmt::Display for CarrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.carrier, self.op)?;
        if let Some(ref i) = self.interface {
            write!(f, " interface {i}")?;
        }
        if let Some(ref a) = self.address {
            write!(f, " {a}")?;
        }
        write!(f, ": {}", self.cause)
    }
}
