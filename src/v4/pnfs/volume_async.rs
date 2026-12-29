use super::*;
use crate::v4::pnfs::volume_client::{rpc, volume_client};
use crate::v4::pnfs::{
    block, scsi,
    volume_io::{Direction, Driver, Plan, Transfer},
};

volume_client!(async, async);

impl Client {
    async fn volume_transfer(&mut self, path: &str, request: Transfer) -> Result<Vec<u8>> {
        self.locks.ensure_valid()?;
        if request.length() == 0 {
            return Ok(Vec::new());
        }
        request
            .offset
            .checked_add(request.length())
            .ok_or_else(|| Error::Protocol("pNFS range overflow".into()))?;
        let (mut metadata, callbacks, recall) = self.pnfs_context(request.kind()).await?;
        let cancel = CancelOnDrop(recall.clone());
        let path = path.to_owned();
        let task = ::tokio::spawn(async move {
            let result = metadata
                .volume_open(&path, &request, &callbacks, &recall)
                .await;
            let shutdown = metadata.destroy_client_id().await;
            drop(callbacks);
            finish_with_close(result, shutdown)
        });
        let result = task.await.map_err(|e| {
            Error::OutcomeUnknown(Box::new(Error::Protocol(format!(
                "pNFS storage worker failed: {e}"
            ))))
        })?;
        drop(cancel);
        result
    }
}
