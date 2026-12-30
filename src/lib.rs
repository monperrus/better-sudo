//! Logic of the trusted sudo screen. Pure, except `proof`: nothing else here touches the terminal, the card, a key or the network.
pub mod advice;
pub mod approve;
pub mod proof;
pub mod record;
pub mod request;
pub mod signed;
pub mod verify;
pub mod view;
