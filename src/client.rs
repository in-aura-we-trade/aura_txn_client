//CODEGEN BELOW - DO NOT TOUCH ME
pub mod aura_txn_send {
    use proto_rs::{proto_message, proto_rpc};

    use crate::TxnAuthInterceptor;

    #[proto_rpc(rpc_package = "aura_txn_rpc", rpc_server = false, rpc_client = true, rpc_client_ctx = "TxnAuthInterceptor")]
    pub trait AuraTxnRpc {
        async fn send_transaction(
            &self,
            request: ::tonic::Request<TxnBytes>,
        ) -> ::core::result::Result<::tonic::Response<Done>, ::tonic::Status>;

        async fn ping(
            &self,
            request: ::tonic::Request<Ping>,
        ) -> ::core::result::Result<::tonic::Response<Pong>, ::tonic::Status>;

    }

    #[proto_message]
    pub struct Done;

    #[proto_message]
    pub struct Ping {
        pub id: u32,
    }

    #[proto_message]
    pub struct Pong {
        pub id: u32,
    }

    #[proto_message]
    pub struct TxnBytes {
        pub bytes: ::proto_rs::alloc::vec::Vec<u8>,
        pub revert_only: bool,
    }

}
