use super::*;
use crate::v4::pnfs::volume_client::{rpc, volume_client};
use crate::v4::pnfs::{
    block, scsi,
    volume_io::{Direction, Driver, Plan, Transfer},
};

volume_client!(sync);

impl Client {
    fn volume_transfer(&mut self, path: &str, request: Transfer) -> Result<Vec<u8>> {
        self.locks.ensure_valid()?;
        if request.length() == 0 {
            return Ok(Vec::new());
        }
        request
            .offset
            .checked_add(request.length())
            .ok_or_else(|| Error::Protocol("pNFS range overflow".into()))?;
        let (mut metadata, callbacks, recall) = self.pnfs_context(request.kind())?;
        let result = metadata.volume_open(path, &request, &callbacks, &recall);
        let shutdown = metadata.destroy_client_id();
        drop(callbacks);
        finish_with_close(result, shutdown)
    }
}
