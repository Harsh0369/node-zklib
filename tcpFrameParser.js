'use strict'

const { PROTOCOL } = require('./constants')

const MAX_TCP_BUFFER = 1024 * 1024
const MAX_TCP_FRAME = PROTOCOL.TCP_PREFIX_LEN + 0xffff

function packetError(code, message, details = {}) {
  return Object.assign(new Error(message), { code, ...details })
}

class TcpFrameParser {
  constructor(maxBuffer = MAX_TCP_BUFFER) {
    this.maxBuffer = maxBuffer
    this.buffer = Buffer.alloc(0)
  }

  push(chunk) {
    if (!Buffer.isBuffer(chunk)) {
      throw packetError('INVALID_PACKET', 'TCP data event did not contain a Buffer')
    }
    if (this.buffer.length + chunk.length > this.maxBuffer) {
      throw packetError('PACKET_BUFFER_LIMIT', 'TCP receive buffer exceeded its configured limit', {
        bufferedLength: this.buffer.length,
        incomingLength: chunk.length,
        maxBuffer: this.maxBuffer,
      })
    }

    this.buffer = this.buffer.length ? Buffer.concat([this.buffer, chunk]) : chunk
    const frames = []
    const magic = PROTOCOL.TCP_MAGIC_PREFIX

    while (this.buffer.length >= magic.length) {
      if (!this.buffer.subarray(0, magic.length).equals(magic)) {
        throw packetError('INVALID_PACKET', 'Invalid TCP packet marker', {
          headerHex: this.buffer.subarray(0, Math.min(16, this.buffer.length)).toString('hex'),
        })
      }
      if (this.buffer.length < PROTOCOL.TCP_PREFIX_LEN) break

      const declaredLength = this.buffer.readUInt16LE(4)
      if (declaredLength < PROTOCOL.ZK_HEADER_LEN) {
        throw packetError('INVALID_PACKET', 'TCP frame declares a payload shorter than the ZK header', {
          declaredLength,
        })
      }
      const frameLength = PROTOCOL.TCP_PREFIX_LEN + declaredLength
      if (frameLength > MAX_TCP_FRAME || frameLength > this.maxBuffer) {
        throw packetError('PACKET_TOO_LARGE', 'TCP frame exceeds the supported maximum size', {
          declaredLength,
          frameLength,
          maxFrame: Math.min(MAX_TCP_FRAME, this.maxBuffer),
        })
      }
      if (this.buffer.length < frameLength) break

      frames.push(this.buffer.subarray(0, frameLength))
      this.buffer = this.buffer.subarray(frameLength)
    }

    return frames
  }

  reset() {
    this.buffer = Buffer.alloc(0)
  }
}

module.exports = { TcpFrameParser, MAX_TCP_BUFFER, MAX_TCP_FRAME }
