use solana_address::{Address, address};
use tonic::{
    Status,
    metadata::{Ascii, MetadataValue},
};

pub const AURA_MIN_TIP: u64 = 1_000_000; //0.001
pub const AURA_REVERT_MIN_TIP: u64 = 100_000_000; //0.1
pub const AURA_MIN_PFEE: u64 = 10_000;
pub const API_KEY_HEADER: &str = "key";

pub const AURA_FEE_ADDRESS: Address = address!("AURAfdCVLzjnaeDGELTSXNyQwugaTm7QkxirQqq1MPZ6");

#[cfg(feature = "client")]
pub mod client;

pub trait TxnAuthInterceptor: Send + Sync + 'static + Sized {
    type Payload;
    fn intercept<T>(
        payload: Self::Payload,
        req: &mut tonic::Request<T>,
    ) -> Result<(), tonic::Status>;
}

impl TxnAuthInterceptor for String {
    type Payload = String;

    fn intercept<T>(
        payload: Self::Payload,
        req: &mut tonic::Request<T>,
    ) -> Result<(), tonic::Status> {
        let payload: MetadataValue<Ascii> = MetadataValue::try_from(payload)
            .map_err(|_| Status::failed_precondition("bad AURA api key"))?;
        req.metadata_mut().append(API_KEY_HEADER, payload);
        Ok(())
    }
}
