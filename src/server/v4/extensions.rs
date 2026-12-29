//! NFSv4.2 storage operations (RFC 7862).
use super::*;
use crate::server::backend::OpenedFile;
use crate::v4::proto::{AppDataBlock, NetLoc, SeekContent};

pub(super) enum Args {
    Allocate(StateId, u64, u64, bool),
    Copy(StateId, StateId, u64, u64, u64, bool, bool, Vec<NetLoc>),
    Clone(StateId, StateId, u64, u64, u64),
    Advise(StateId, u64, u64, Bitmap),
    ReadPlus(StateId, u64, u32),
    Seek(StateId, u64, u32),
    WriteSame(StateId, u32, AppDataBlock),
    Offload(StateId, bool),
    CopyNotify(StateId, NetLoc),
    LayoutError(crate::v4::proto::LayoutErrorArgs),
    LayoutStats(crate::v4::proto::LayoutStatsArgs),
}

pub(super) fn parse(code: u32, d: &mut Decoder<'_>, max_io: usize) -> Result<Args, RpcError> {
    Ok(match code {
        59 | 62 => Args::Allocate(
            StateId::decode(d)?,
            d.read_u64()?,
            d.read_u64()?,
            code == 62,
        ),
        60 => {
            let source = StateId::decode(d)?;
            let target = StateId::decode(d)?;
            let source_offset = d.read_u64()?;
            let target_offset = d.read_u64()?;
            let count = d.read_u64()?;
            let consecutive = d.read_bool()?;
            let synchronous = d.read_bool()?;
            Args::Copy(
                source,
                target,
                source_offset,
                target_offset,
                count,
                consecutive,
                synchronous,
                d.read_array::<NetLoc>(16)?,
            )
        }
        61 => Args::CopyNotify(StateId::decode(d)?, NetLoc::decode(d)?),
        63 => Args::Advise(
            StateId::decode(d)?,
            d.read_u64()?,
            d.read_u64()?,
            Bitmap::decode(d)?,
        ),
        64 => {
            use crate::v4::proto::{DeviceError, LayoutErrorArgs, OpCode};
            let offset = d.read_u64()?;
            let length = d.read_u64()?;
            let stateid = StateId::decode(d)?;
            let count = d.read_u32()?;
            if count > 64 {
                return Err(RpcError::GarbageArgs);
            }
            let mut errors = Vec::new();
            for _ in 0..count {
                errors.push(DeviceError {
                    device_id: fixed(d)?,
                    status: Status::from_u32(d.read_u32()?),
                    opnum: OpCode::from_u32(d.read_u32()?).ok_or(RpcError::GarbageArgs)?,
                });
            }
            Args::LayoutError(LayoutErrorArgs {
                offset,
                length,
                stateid,
                errors,
            })
        }
        65 => {
            use crate::v4::proto::{IoInfo, LayoutStatsArgs, LayoutType, LayoutUpdate};
            Args::LayoutStats(LayoutStatsArgs {
                offset: d.read_u64()?,
                length: d.read_u64()?,
                stateid: StateId::decode(d)?,
                read: IoInfo {
                    count: d.read_u64()?,
                    bytes: d.read_u64()?,
                },
                write: IoInfo {
                    count: d.read_u64()?,
                    bytes: d.read_u64()?,
                },
                device_id: fixed(d)?,
                layout_update: LayoutUpdate {
                    layout_type: LayoutType::from_u32(d.read_u32()?),
                    body: d.read_opaque_vec(64 * 1024)?,
                },
            })
        }
        66 | 67 => Args::Offload(StateId::decode(d)?, code == 66),
        68 => Args::ReadPlus(StateId::decode(d)?, d.read_u64()?, d.read_u32()?),
        69 => Args::Seek(StateId::decode(d)?, d.read_u64()?, d.read_u32()?),
        70 => Args::WriteSame(
            StateId::decode(d)?,
            d.read_u32()?,
            AppDataBlock {
                offset: d.read_u64()?,
                block_size: d.read_u64()?,
                block_count: d.read_u64()?,
                block_number_offset: d.read_u64()?,
                block_number: d.read_u32()?,
                pattern_offset: d.read_u64()?,
                pattern: d.read_opaque_vec(max_io)?,
            },
        ),
        71 => Args::Clone(
            StateId::decode(d)?,
            StateId::decode(d)?,
            d.read_u64()?,
            d.read_u64()?,
            d.read_u64()?,
        ),
        _ => return Err(RpcError::GarbageArgs),
    })
}

pub(super) fn reply_budget(args: &Args, max_io: u32) -> usize {
    match args {
        Args::ReadPlus(_, _, count) => (*count).min(max_io) as usize + 8192,
        Args::Advise(_, _, _, hints) => hints.words().len() * 4 + 32,
        _ => 128,
    }
}

fn checked_range(offset: u64, count: u64) -> NResult<()> {
    if offset > i64::MAX as u64
        || offset
            .checked_add(count)
            .is_none_or(|end| end > i64::MAX as u64)
    {
        Err(Status::Fbig)
    } else {
        Ok(())
    }
}

fn write_response(shared: &Shared, count: u64, e: &mut Encoder) {
    e.write_u32(0); // No asynchronous callback state.
    e.write_u64(count);
    e.write_u32(2); // FileSync: backend commits data and metadata.
    e.write_fixed_opaque(&shared.verifier);
}

pub(super) fn execute(
    shared: &Shared,
    cred: &Credentials,
    state: &mut State,
    context: &mut Context,
    args: &Args,
    e: &mut Encoder,
) -> NResult<()> {
    match args {
        Args::Allocate(id, offset, count, punch) => {
            writable(shared, context)?;
            checked_range(*offset, *count)?;
            if *count == 0 {
                return Err(Status::Inval);
            }
            let file = access_file(shared, cred, state, context, *id, context.real()?, 2)?;
            if *punch {
                file.deallocate(*offset, *count)
            } else {
                file.allocate(*offset, *count)
            }
            .map_err(nf)?;
        }
        Args::Seek(id, offset, content) => {
            let content = SeekContent::from_u32(*content).ok_or(Status::Inval)?;
            let file = access_file(shared, cred, state, context, *id, context.real()?, 1)?;
            let found = file.seek(*offset, content).map_err(nf)?;
            e.write_bool(found.eof);
            e.write_u64(found.offset);
        }
        Args::Advise(id, offset, count, hints) => {
            checked_range(*offset, *count)?;
            let file = access_file(shared, cred, state, context, *id, context.real()?, 0)?;
            let accepted = file.advise(*offset, *count, hints).map_err(nf)?;
            enc(accepted.encode(e))?;
        }
        Args::ReadPlus(id, offset, count) => {
            let file = access_file(shared, cred, state, context, *id, context.real()?, 1)?;
            read_plus(
                file.as_ref(),
                *offset,
                (*count).min(shared.options.max_io_size),
                e,
            )?;
        }
        Args::Copy(
            source_id,
            target_id,
            source_offset,
            target_offset,
            count,
            _consecutive,
            synchronous,
            servers,
        ) => {
            if !servers.is_empty() {
                writable(shared, context)?;
                checked_range(*source_offset, *count)?;
                checked_range(*target_offset, *count)?;
                let target =
                    access_file(shared, cred, state, context, *target_id, context.real()?, 2)?;
                if !target.getattr().map_err(nf)?.is_file() {
                    return Err(Status::WrongType);
                }
                if *synchronous {
                    e.write_bool(true);
                    e.write_bool(false);
                    return Err(Status::OffloadNoReqs);
                }
                return offload::start(
                    shared,
                    cred,
                    state,
                    context,
                    None,
                    target,
                    *source_id,
                    *source_offset,
                    *target_offset,
                    *count,
                    servers,
                    e,
                );
            }
            writable(shared, context)?;
            let (source, target) =
                copy_files(shared, cred, state, context, *source_id, *target_id, false)?;
            let size = source.getattr().map_err(nf)?.size;
            let count = if *count == 0 {
                size.saturating_sub(*source_offset)
            } else {
                *count
            };
            if *source_offset > size
                || source_offset
                    .checked_add(count)
                    .is_none_or(|end| end > size)
            {
                return Err(Status::Inval);
            }
            checked_range(*target_offset, count)?;
            if !*synchronous {
                return offload::start(
                    shared,
                    cred,
                    state,
                    context,
                    Some(source),
                    target,
                    *source_id,
                    *source_offset,
                    *target_offset,
                    count,
                    servers,
                    e,
                );
            }
            // Bound synchronous work; clients can continue from the returned count.
            let copied = source
                .copy_to(
                    target.as_ref(),
                    *source_offset,
                    *target_offset,
                    count.min(64 * 1024 * 1024),
                )
                .map_err(nf)?;
            write_response(shared, copied, e);
            e.write_bool(true);
            e.write_bool(true);
        }
        Args::Clone(source_id, target_id, source_offset, target_offset, count) => {
            writable(shared, context)?;
            let (source, target) =
                copy_files(shared, cred, state, context, *source_id, *target_id, true)?;
            let size = source.getattr().map_err(nf)?.size;
            let count = if *count == 0 {
                size.saturating_sub(*source_offset)
            } else {
                *count
            };
            if *source_offset > size
                || source_offset
                    .checked_add(count)
                    .is_none_or(|end| end > size)
            {
                return Err(Status::Inval);
            }
            checked_range(*target_offset, count)?;
            // CLONE permits the same file, provided the two ranges do not
            // overlap (RFC 7862 section 15.13.3). COPY requires distinct files.
            if context.current == context.saved
                && *source_offset < target_offset + count
                && *target_offset < source_offset + count
            {
                return Err(Status::Inval);
            }
            if count != 0 {
                source
                    .clone_to(target.as_ref(), *source_offset, *target_offset, count)
                    .map_err(nf)?;
            }
        }
        Args::WriteSame(id, stability, block) => {
            writable(shared, context)?;
            if *stability > 2 {
                return Err(Status::Inval);
            }
            validate_block(block)?;
            let file = access_file(shared, cred, state, context, *id, context.real()?, 2)?;
            let count = write_same(file.as_ref(), block)?;
            write_response(shared, count, e);
        }
        Args::Offload(id, true) => return offload::cancel(cred, state, context, *id),
        Args::Offload(id, false) => return offload::status(cred, state, context, *id, e),
        Args::CopyNotify(id, destination) => {
            return offload::notify(shared, cred, state, context, *id, destination, e);
        }
        Args::LayoutError(args) => return pnfs::report_error(shared, cred, state, context, args),
        Args::LayoutStats(args) => return pnfs::report_stats(shared, cred, state, context, args),
    }
    Ok(())
}

type OpenPair = (
    std::sync::Arc<dyn OpenedFile>,
    std::sync::Arc<dyn OpenedFile>,
);
fn copy_files(
    shared: &Shared,
    cred: &Credentials,
    state: &State,
    context: &Context,
    source_id: StateId,
    target_id: StateId,
    allow_same_file: bool,
) -> NResult<OpenPair> {
    let source_node = match context.saved.ok_or(Status::NoFileHandle)? {
        Node::Real(id) => id,
        Node::Pseudo(_) => return Err(Status::WrongType),
    };
    let target_node = context.real()?;
    if !allow_same_file && source_node == target_node {
        return Err(Status::Inval);
    }
    // The saved stateid is the implicit source state for a current-stateid argument.
    let source_context = Context {
        session_id: context.session_id,
        gss_principal: context.gss_principal.clone(),
        gss_mechanism: context.gss_mechanism.clone(),
        ssv_client: context.ssv_client,
        current: context.saved,
        saved: context.saved,
        client: context.client,
        current_state: context.saved_state,
        saved_state: context.saved_state,
        minor_version: context.minor_version,
        peer: context.peer,
        gss_service: context.gss_service,
        current_foreign: None,
        saved_foreign: None,
    };
    let source = access_file(
        shared,
        cred,
        state,
        &source_context,
        source_id,
        source_node,
        1,
    )?;
    let target = access_file(shared, cred, state, context, target_id, target_node, 2)?;
    if !source.getattr().map_err(nf)?.is_file() || !target.getattr().map_err(nf)?.is_file() {
        return Err(Status::WrongType);
    }
    Ok((source, target))
}

fn read_plus(file: &dyn OpenedFile, offset: u64, count: u32, output: &mut Encoder) -> NResult<()> {
    let size = file.getattr().map_err(nf)?.size;
    let end = offset.saturating_add(u64::from(count)).min(size);
    let mut cursor = offset;
    let mut segments = Vec::new();
    while cursor < end && segments.len() < 256 {
        let data = match file.seek(cursor, SeekContent::Data) {
            Ok(next) => Some(next),
            Err(crate::v3::NfsStatus::NotSupported) => None,
            // A concurrent truncate can move EOF behind the current cursor
            // after GETATTR. Report a successful short read, as READ does.
            Err(crate::v3::NfsStatus::Nxio) if cursor >= file.getattr().map_err(nf)?.size => break,
            Err(error) => return Err(nf(error)),
        };
        if let Some(next) = data
            && (next.eof || next.offset > cursor)
        {
            let next = if next.eof { end } else { next.offset.min(end) };
            let mut segment = Encoder::new();
            segment.write_u32(1);
            segment.write_u64(cursor);
            segment.write_u64(next - cursor);
            segments.push(segment.into_bytes());
            cursor = next;
            continue;
        }
        let hole = match file.seek(cursor, SeekContent::Hole) {
            Ok(next) => Some(next),
            Err(crate::v3::NfsStatus::NotSupported) => None,
            // A concurrent truncate can move EOF behind the current cursor
            // after GETATTR. Report a successful short read, as READ does.
            Err(crate::v3::NfsStatus::Nxio) if cursor >= file.getattr().map_err(nf)?.size => break,
            Err(error) => return Err(nf(error)),
        };
        let limit = hole
            .filter(|next| next.offset > cursor)
            .map_or(end, |next| next.offset.min(end));
        let (bytes, eof) = file.read(cursor, (limit - cursor) as u32).map_err(nf)?;
        if bytes.is_empty() {
            break;
        }
        let mut segment = Encoder::new();
        segment.write_u32(0);
        segment.write_u64(cursor);
        enc(segment.write_opaque(&bytes, count as usize))?;
        cursor += bytes.len() as u64;
        segments.push(segment.into_bytes());
        if eof {
            break;
        }
    }
    output.write_bool(cursor >= file.getattr().map_err(nf)?.size);
    output.write_u32(segments.len() as u32);
    for segment in segments {
        output.write_fixed_opaque(&segment);
    }
    Ok(())
}

fn validate_block(block: &AppDataBlock) -> NResult<()> {
    let total = block
        .block_size
        .checked_mul(block.block_count)
        .ok_or(Status::Fbig)?;
    checked_range(block.offset, total)?;
    if block.block_size == 0 || block.block_count == 0 {
        return Err(Status::Inval);
    }
    if block.block_size > 1024 * 1024 || total > 64 * 1024 * 1024 {
        return Err(Status::Resource);
    }
    if block.block_number_offset != u64::MAX
        && block
            .block_number_offset
            .checked_add(8)
            .is_none_or(|end| end > block.block_size)
    {
        return Err(Status::Inval);
    }
    if block.pattern_offset != u64::MAX
        && block
            .pattern_offset
            .checked_add(block.pattern.len() as u64)
            .is_none_or(|end| end > block.block_size)
    {
        return Err(Status::Inval);
    }
    if block.block_number_offset != u64::MAX
        && block.pattern_offset != u64::MAX
        && !block.pattern.is_empty()
        && block.block_number_offset < block.pattern_offset + block.pattern.len() as u64
        && block.pattern_offset < block.block_number_offset + 8
    {
        return Err(Status::Inval);
    }
    Ok(())
}

fn write_same(file: &dyn OpenedFile, block: &AppDataBlock) -> NResult<u64> {
    validate_block(block)?;
    let mut unit = vec![0; block.block_size as usize];
    if block.pattern_offset != u64::MAX {
        let start = block.pattern_offset as usize;
        unit[start..start + block.pattern.len()].copy_from_slice(&block.pattern);
    }
    let mut batch = Vec::with_capacity(1024 * 1024);
    let mut written = 0u64;
    if block.block_number_offset == u64::MAX {
        // Fill a whole batch by doubling the repeated pattern. A one-byte
        // ADB must not require 64 million tiny iterations under the state lock.
        let per_batch = (1024 * 1024 / unit.len()).min(block.block_count as usize);
        let batch_size = per_batch * unit.len();
        batch.extend_from_slice(&unit);
        while batch.len() < batch_size {
            let next = batch.len().min(batch_size - batch.len());
            batch.extend_from_within(..next);
        }
        let total = block.block_size * block.block_count;
        while written < total {
            let count = (total - written).min(batch.len() as u64) as usize;
            flush(file, block.offset + written, &batch[..count])?;
            written += count as u64;
        }
        file.commit().map_err(nf)?;
        return Ok(written);
    }
    for index in 0..block.block_count {
        if block.block_number_offset != u64::MAX {
            let start = block.block_number_offset as usize;
            unit[start..start + 8]
                .copy_from_slice(&(u64::from(block.block_number) + index).to_be_bytes());
        }
        if batch.len() + unit.len() > 1024 * 1024 {
            flush(file, block.offset + written, &batch)?;
            written += batch.len() as u64;
            batch.clear();
        }
        batch.extend_from_slice(&unit);
    }
    flush(file, block.offset + written, &batch)?;
    written += batch.len() as u64;
    file.commit().map_err(nf)?;
    Ok(written)
}

fn flush(file: &dyn OpenedFile, mut offset: u64, mut bytes: &[u8]) -> NResult<()> {
    while !bytes.is_empty() {
        let count = file.write(offset, bytes).map_err(nf)? as usize;
        if count == 0 || count > bytes.len() {
            return Err(Status::Io);
        }
        bytes = &bytes[count..];
        offset += count as u64;
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::server::{FileSystem, LocalFileSystem, Server};
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct ObservedFile {
        inner: Arc<dyn OpenedFile>,
        clones: AtomicU64,
        truncate_on_seek: AtomicBool,
        written: Mutex<Vec<usize>>,
    }
    impl OpenedFile for ObservedFile {
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn node_id(&self) -> u64 {
            self.inner.node_id()
        }
        fn getattr(&self) -> crate::server::backend::FsResult<FileAttr> {
            self.inner.getattr()
        }
        fn read(
            &self,
            offset: u64,
            count: u32,
        ) -> crate::server::backend::FsResult<(Vec<u8>, bool)> {
            self.inner.read(offset, count)
        }
        fn write(&self, _offset: u64, data: &[u8]) -> crate::server::backend::FsResult<u32> {
            assert!(data.iter().all(|byte| *byte == 0x5a));
            self.written.lock().unwrap().push(data.len());
            Ok(data.len() as u32)
        }
        fn commit(&self) -> crate::server::backend::FsResult<()> {
            Ok(())
        }
        fn set_len(&self, size: u64) -> crate::server::backend::FsResult<()> {
            self.inner.set_len(size)
        }
        fn seek(
            &self,
            offset: u64,
            content: SeekContent,
        ) -> crate::server::backend::FsResult<crate::v4::SeekResult> {
            if self.truncate_on_seek.swap(false, Ordering::Relaxed) {
                self.inner.set_len(0)?;
            }
            self.inner.seek(offset, content)
        }
        fn clone_to(
            &self,
            _target: &dyn OpenedFile,
            _source_offset: u64,
            _target_offset: u64,
            _count: u64,
        ) -> crate::server::backend::FsResult<()> {
            self.clones.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }
    struct Fixture {
        path: PathBuf,
        shared: Shared,
        state: State,
        context: Context,
        cred: Credentials,
        file: Arc<ObservedFile>,
        id: StateId,
    }
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            let path = std::env::temp_dir().join(format!(
                "nfs-v42-audit-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("file"), vec![1; 8192]).unwrap();
            let metadata = std::fs::metadata(path.join("file")).unwrap();
            use std::os::unix::fs::MetadataExt;
            let cred = Credentials {
                uid: metadata.uid(),
                gid: metadata.gid(),
                groups: vec![],
            };
            let fs = LocalFileSystem::new(&path).unwrap();
            let node = fs.lookup(fs.root(), "file", &cred).unwrap();
            let file = Arc::new(ObservedFile {
                inner: fs.open(node, true, true, &cred).unwrap(),
                clones: AtomicU64::new(0),
                truncate_on_seek: AtomicBool::new(false),
                written: Mutex::new(Vec::new()),
            });
            let builder = Server::builder(fs);
            let shared = Shared {
                exports: None,
                view: None,
                quota: None,
                failover: None,
                management: Default::default(),
                replay: Default::default(),
                fs: builder.fs,
                options: builder.options,
                verifier: [9; 8],
                handles: Mutex::new(Default::default()).into(),
                v4: Mutex::new(State::new([9; 8])).into(),
                recovery: None,
                security: None,
                copy: builder.copy,
                distributed: None,
                locks: Mutex::new(Default::default()).into(),
                nlm: Mutex::new(
                    crate::server::nlm::State::new([9; 8], None, "localhost".into()).unwrap(),
                )
                .into(),
                callbacks: Arc::new(crate::server::callback::Registry::default()),
                pnfs_address: None,
                address: "127.0.0.1:2049".parse().unwrap(),
                rpcbind_address: None,
            };
            let mut state = State::new([9; 8]);
            let id = StateId {
                seqid: 1,
                other: [1; 12],
            };
            state.opens.insert(
                id.other,
                Open {
                    client: 11,
                    identity: StateIdentity {
                        uid: cred.uid,
                        ..Default::default()
                    },
                    node,
                    owner: vec![1],
                    access: 3,
                    deny: 0,
                    sequence: 1,
                    wire_handle: vec![],
                    read_file: Some(file.clone()),
                    write_file: Some(file.clone()),
                },
            );
            let context = Context {
                session_id: None,
                gss_principal: None,
                gss_mechanism: None,
                ssv_client: None,
                minor_version: 2,
                peer: None,
                gss_service: None,
                current_foreign: None,
                saved_foreign: None,
                current: Some(Node::Real(node)),
                saved: Some(Node::Real(node)),
                client: Some(11),
                current_state: None,
                saved_state: None,
            };
            Self {
                path,
                shared,
                state,
                context,
                cred,
                file,
                id,
            }
        }
        fn execute(&mut self, args: Args) -> NResult<()> {
            execute(
                &self.shared,
                &self.cred,
                &mut self.state,
                &mut self.context,
                &args,
                &mut Encoder::new(),
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn clone_allows_nonoverlapping_same_file_and_preserves_state_permissions() {
        let mut f = Fixture::new();
        f.execute(Args::Clone(f.id, f.id, 0, 4096, 4096)).unwrap();
        assert_eq!(f.file.clones.load(Ordering::Relaxed), 1);
        assert_eq!(
            f.execute(Args::Clone(f.id, f.id, 0, 0, 4096)),
            Err(Status::Inval)
        );
        assert_eq!(
            f.execute(Args::Copy(
                f.id,
                f.id,
                0,
                4096,
                4096,
                true,
                true,
                Vec::new()
            )),
            Err(Status::Inval)
        );
        assert_eq!(f.file.clones.load(Ordering::Relaxed), 1);
        f.state.opens.get_mut(&f.id.other).unwrap().access = 1;
        assert_eq!(
            f.execute(Args::Clone(f.id, f.id, 0, 4096, 4096)),
            Err(Status::OpenMode)
        );
        assert_eq!(f.file.clones.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn read_plus_handles_truncation_between_getattr_and_seek() {
        let f = Fixture::new();
        f.file.truncate_on_seek.store(true, Ordering::Relaxed);
        let mut encoded = Encoder::new();
        read_plus(f.file.as_ref(), 4096, 4096, &mut encoded).unwrap();
        let mut d = Decoder::new(encoded.as_slice());
        assert!(d.read_bool().unwrap());
        assert_eq!(d.read_u32().unwrap(), 0);
        d.finish().unwrap();
    }

    #[test]
    fn write_same_tiny_blocks_are_batched_with_a_bounded_write_count() {
        let f = Fixture::new();
        let block = AppDataBlock {
            offset: 0,
            block_size: 1,
            block_count: 64 * 1024 * 1024,
            block_number_offset: u64::MAX,
            block_number: 0,
            pattern_offset: 0,
            pattern: vec![0x5a],
        };
        assert_eq!(
            write_same(f.file.as_ref(), &block).unwrap(),
            block.block_count
        );
        let writes = f.file.written.lock().unwrap();
        assert_eq!(writes.len(), 64);
        assert!(writes.iter().all(|count| *count == 1024 * 1024));
    }
}
