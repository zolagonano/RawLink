use crate::Error;

pub(super) enum AdmissionError {
    Timeout,
    Carrier(Error),
}
