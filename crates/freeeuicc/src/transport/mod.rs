//! The card's interfaces at the APDU level: command APDUs in, response
//! APDUs out ([`apdu`]).  How the APDUs travel (ISO/IEC 7816-3, USB CCID, a
//! PC/SC driver, a network protocol) is the platform's business.

pub mod apdu;

/// An interface of the card.  Each has its own logical channels and its own
/// GET RESPONSE state, so management hosts can use the card while a terminal
/// uses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Interface {
    /// The terminal (a phone, a modem, the reader of a PC/SC LPA): the
    /// interface of ETSI TS 102 221, with the SIM Toolkit.
    Terminal = 0,
    /// A management host beside the terminal (an LPA): no toolkit.
    HostA = 1,
    /// A second management host.
    HostB = 2,
}

impl Interface {
    /// Every interface, by its index.
    pub const ALL: [Interface; 3] = [Interface::Terminal, Interface::HostA, Interface::HostB];

    /// The index of the interface's entry in per-interface tables.
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The interface of a table index (0 the terminal, 1 and 2 the hosts).
    pub fn from_index(index: usize) -> Option<Interface> {
        Interface::ALL.get(index).copied()
    }

    /// A host management interface, not the terminal.
    pub(crate) const fn is_host(self) -> bool {
        !matches!(self, Interface::Terminal)
    }
}
