//! Carrier abstraction — sim, tcp. NO UDP fallback, NO custom-IP.
use crate::error::Error;
pub mod errors;
pub(crate) mod pacing;
pub mod sim;
pub mod tcp;
pub use sim::{DelayPattern, LossPattern, SimAddr, SimCarrier, SimConfig};
pub use tcp::{TcpAddr, TcpCarrier, TcpListenerCarrier};

pub trait CarrierAddress: Clone + Send + Sync + 'static {}

pub type CarrierPacket<A> = (A, Vec<u8>);

pub trait Carrier: Send + Sync {
    type Address: CarrierAddress;

    fn send(&self, dst: Self::Address, packet: &[u8]) -> Result<(), Error>;
    fn recv(&self) -> Result<Option<CarrierPacket<Self::Address>>, Error>;
    fn mtu(&self) -> usize;
    /// Sender-side packet budget. May be smaller than the receive MTU when
    /// pacing; reducing it must not make valid large peer packets unreadable.
    fn send_mtu(&self) -> usize {
        self.mtu()
    }
    fn local_addr(&self) -> Self::Address;

    /// Only the writer may send idle cover traffic: reads must never block on writes.
    fn idle_tick(&self) -> Result<(), Error> {
        Ok(())
    }
}
