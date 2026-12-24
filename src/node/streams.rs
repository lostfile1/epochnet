//! The stream API: reliable byte streams to cards.

use super::*;

impl Node {
    // ---------------------------------------------------------- streams

    /// Open a reliable stream to a card (looked up if needed).
    pub fn open_stream(&mut self, peer: &VerifyingKey) -> u32 {
        if self.resolve(peer).is_none() {
            self.find(peer);
        }
        self.streams.open(*peer)
    }

    pub fn stream_write(&mut self, peer: &VerifyingKey, id: u32, data: &[u8]) -> Result<(), Error> {
        self.streams.write(peer, id, data).map_err(Error::Stream)
    }

    /// No more data from our side. The peer gets `Finished` once it has it all.
    pub fn stream_finish(&mut self, peer: &VerifyingKey, id: u32) -> Result<(), Error> {
        self.streams.finish(peer, id).map_err(Error::Stream)
    }

    pub fn stream_reset(&mut self, peer: &VerifyingKey, id: u32) {
        if let Some(f) = self.streams.reset(peer, id) {
            self.send_stream_frame(peer, &f);
        }
    }

    /// (chunks acknowledged, chunks written) for our side of a stream.
    pub fn stream_progress(&self, peer: &VerifyingKey, id: u32) -> Option<(u32, u32)> {
        self.streams.progress(peer, id)
    }

    /// Bytes written to a stream but not acknowledged yet (roughly). Writers
    /// of big data keep this small and write more as it drains, so nothing
    /// large is ever held in memory.
    pub fn stream_backlog(&self, peer: &VerifyingKey, id: u32) -> Option<usize> {
        self.streams.backlog(peer, id).map(|c| c * crate::stream::CHUNK)
    }

    /// Send any amount of data reliably: opens a stream, writes, finishes.
    pub fn send_bulk(&mut self, peer: &VerifyingKey, data: &[u8]) -> Result<u32, Error> {
        let id = self.open_stream(peer);
        self.stream_write(peer, id, data)?;
        self.stream_finish(peer, id)?;
        Ok(id)
    }

    pub fn take_stream_events(&mut self) -> Vec<StreamEvent> {
        self.streams.take_events()
    }

    pub(crate) fn send_stream_frame(&mut self, peer: &VerifyingKey, frame: &[u8]) {
        let Some(dst) = self.resolve(peer) else {
            self.find(peer); // the retransmit timer will try again once we know where they are
            return;
        };
        let mut inner = Vec::with_capacity(frame.len() + 1);
        inner.push(INNER_STREAM);
        inner.extend_from_slice(frame);
        if let Ok((pkt, via)) = self.seal_raw(&dst, &inner) {
            let _ = self.send_link(&via, &pkt);
        }
    }

}
