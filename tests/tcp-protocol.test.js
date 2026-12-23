'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const net = require('node:net')
const { EventEmitter } = require('node:events')
const { TcpFrameParser } = require('../tcpFrameParser')
const ZKLibTCP = require('../zklibtcp')
const ZKLibUDP = require('../zklibudp')
const ZKLib = require('../zklib')
const { COMMANDS, PROTOCOL, FREE_SIZES_OFFSETS } = require('../constants')
const { ZKError } = require('../zkerror')
const { isEventPacketUDP, exportErrorMessage } = require('../utils')

function makeFrame(commandId, payload = Buffer.alloc(0), sessionId = 3, replyId = 4) {
  const inner = Buffer.alloc(PROTOCOL.ZK_HEADER_LEN + payload.length)
  inner.writeUInt16LE(commandId, 0)
  inner.writeUInt16LE(sessionId, 4)
  inner.writeUInt16LE(replyId, 6)
  payload.copy(inner, PROTOCOL.ZK_HEADER_LEN)
  const prefix = Buffer.concat([PROTOCOL.TCP_MAGIC_PREFIX, Buffer.from([0x13, 0, 0, 0])])
  prefix.writeUInt16LE(inner.length, 4)
  return Buffer.concat([prefix, inner])
}

function makeUDPReply(commandId, sessionId = 3, payload = Buffer.alloc(0)) {
  const reply = Buffer.alloc(PROTOCOL.ZK_HEADER_LEN + payload.length)
  reply.writeUInt16LE(commandId, 0)
  reply.writeUInt16LE(sessionId, 4)
  payload.copy(reply, PROTOCOL.ZK_HEADER_LEN)
  return reply
}

test('TCP parser handles fragmented headers and payloads', () => {
  const parser = new TcpFrameParser()
  const frame = makeFrame(COMMANDS.CMD_ACK_OK, Buffer.from([1, 2, 3, 4]))
  assert.deepEqual(parser.push(frame.subarray(0, 3)), [])
  assert.deepEqual(parser.push(frame.subarray(3, 11)), [])
  assert.deepEqual(parser.push(frame.subarray(11)), [frame])
})

test('TCP parser extracts multiple frames and preserves a trailing partial frame', () => {
  const parser = new TcpFrameParser()
  const first = makeFrame(COMMANDS.CMD_ACK_OK)
  const second = makeFrame(COMMANDS.CMD_DATA, Buffer.from([5, 6]))
  assert.deepEqual(parser.push(Buffer.concat([first, second.subarray(0, 10)])), [first])
  assert.deepEqual(parser.push(second.subarray(10)), [second])
})

test('TCP parser rejects bad markers and too-short declared payloads', () => {
  const parser = new TcpFrameParser()
  assert.throws(() => parser.push(Buffer.from('nope')), { code: 'INVALID_PACKET' })
  const short = Buffer.concat([PROTOCOL.TCP_MAGIC_PREFIX, Buffer.from([0x13, 0, 7, 0])])
  assert.throws(() => parser.push(short), { code: 'INVALID_PACKET' })
})

test('short UDP datagrams are not misclassified as event packets', () => {
  assert.equal(isEventPacketUDP(Buffer.from([1, 2])), false)
  assert.equal(exportErrorMessage(123456), 'UNKNOWN_COMMAND(123456)')
})

test('frame waiter receives a complete frame after fragmented socket events', async () => {
  const tcp = new ZKLibTCP('127.0.0.1', 4370, 1000)
  const pending = tcp._nextFrame(500, 'test response')
  const frame = makeFrame(COMMANDS.CMD_ACK_OK)
  tcp._handleSocketData(frame.subarray(0, 7))
  tcp._handleSocketData(frame.subarray(7))
  assert.deepEqual(await pending, frame)
})

test('response waiters time out with an operation-specific code and remove themselves', async () => {
  const tcp = new ZKLibTCP('127.0.0.1')
  await assert.rejects(tcp._nextFrame(5, 'initial data response'), { code: 'DATA_RESPONSE_TIMEOUT' })
  assert.equal(tcp._frameWaiters.length, 0)
})

test('TCP handshake authenticates with Comm Key 0 when requested', async () => {
  const tcp = new ZKLibTCP('127.0.0.1')
  const commands = []
  tcp.executeCmd = async command => {
    commands.push(command)
    return command === COMMANDS.CMD_CONNECT
      ? makeUDPReply(COMMANDS.CMD_ACK_UNAUTH, 19)
      : makeUDPReply(COMMANDS.CMD_ACK_OK, 19)
  }
  assert.equal(await tcp.connect(), true)
  assert.deepEqual(commands, [COMMANDS.CMD_CONNECT, COMMANDS.CMD_AUTH])
  assert.equal(tcp.is_connect, true)
})

test('TCP handshake treats response 6001 as a legacy authentication request', async () => {
  const tcp = new ZKLibTCP('127.0.0.1', 4370, 1000, 0)
  const commands = []
  tcp.executeCmd = async command => {
    commands.push(command)
    return command === COMMANDS.CMD_CONNECT
      ? makeUDPReply(6001, 19)
      : makeUDPReply(COMMANDS.CMD_ACK_OK, 19)
  }
  assert.equal(await tcp.connect(), true)
  assert.deepEqual(commands, [COMMANDS.CMD_CONNECT, COMMANDS.CMD_AUTH])
  assert.equal(tcp.is_connect, true)
})

test('TCP handshake rejects an explicit device error instead of reporting connected', async () => {
  const tcp = new ZKLibTCP('127.0.0.1')
  tcp.executeCmd = async () => makeUDPReply(COMMANDS.CMD_ACK_ERROR)
  await assert.rejects(tcp.connect(), { code: 'DEVICE_CONNECTION_REJECTED' })
  assert.equal(tcp.is_connect, false)
})

test('TCP handshake authenticates when a communication key is configured', async () => {
  const tcp = new ZKLibTCP('127.0.0.1', 4370, 1000, 1234)
  const commands = []
  tcp.sessionId = 77
  tcp.executeCmd = async command => {
    commands.push(command)
    return command === COMMANDS.CMD_CONNECT
      ? makeUDPReply(COMMANDS.CMD_ACK_UNAUTH, 77)
      : makeUDPReply(COMMANDS.CMD_ACK_OK, 77)
  }
  assert.equal(await tcp.connect(), true)
  assert.deepEqual(commands, [COMMANDS.CMD_CONNECT, COMMANDS.CMD_AUTH])
  assert.equal(tcp.is_connect, true)
})

test('UDP handshake rejects non-success acknowledgements and supports COM key auth', async () => {
  const noKey = new ZKLibUDP('127.0.0.1', 4370, 1000, 4000, 0)
  noKey.executeCmd = async () => makeUDPReply(COMMANDS.CMD_ACK_UNAUTH)
  await assert.rejects(noKey.connect(), { code: 'AUTHENTICATION_REQUIRED' })
  assert.equal(noKey.is_connect, false)

  const keyed = new ZKLibUDP('127.0.0.1', 4370, 1000, 4000, 1234)
  const commands = []
  keyed.executeCmd = async command => {
    commands.push(command)
    return command === COMMANDS.CMD_CONNECT
      ? makeUDPReply(COMMANDS.CMD_ACK_UNAUTH, 77)
      : makeUDPReply(COMMANDS.CMD_ACK_OK, 77)
  }
  assert.equal(await keyed.connect(), true)
  assert.deepEqual(commands, [COMMANDS.CMD_CONNECT, COMMANDS.CMD_AUTH])
})

test('explicit UDP selection does not attempt TCP first', async () => {
  const client = new ZKLib('127.0.0.1', 4370, 1000, 4000, 0, 'udp')
  client.zklibTcp.createSocket = async () => { throw new Error('TCP must not be attempted') }
  client.zklibUdp.createSocket = async () => { client.zklibUdp.socket = {} }
  client.zklibUdp.connect = async () => { client.zklibUdp.is_connect = true; return true }
  await client.createSocket()
  assert.equal(client.connectionType, 'udp')
})

test('TCP refused fallback is limited to auto mode', async () => {
  const explicitTcp = new ZKLib('127.0.0.1', 4370, 1000, 4000, 0, 'tcp')
  explicitTcp.zklibTcp.createSocket = async () => { throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' }) }
  explicitTcp.zklibUdp.createSocket = async () => { throw new Error('UDP fallback must not run') }
  await assert.rejects(explicitTcp.createSocket(), { code: 'ECONNREFUSED' })

  const automatic = new ZKLib('127.0.0.1', 4370, 1000, 4000)
  automatic.zklibTcp.createSocket = async () => { throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' }) }
  automatic.zklibUdp.createSocket = async () => { automatic.zklibUdp.socket = {} }
  automatic.zklibUdp.connect = async () => { automatic.zklibUdp.is_connect = true; return true }
  await automatic.createSocket()
  assert.equal(automatic.connectionType, 'udp')
})

test('UDP buffered read handles exact-size transfers without sending an empty final chunk', async () => {
  const udp = new ZKLibUDP('127.0.0.1', 4370, 500, 4000)
  const socket = new EventEmitter()
  const requests = []
  socket.send = (message, offset, length, port, ip, callback) => {
    const command = message.readUInt16LE(0)
    requests.push({ command, size: command === COMMANDS.CMD_DATA_RDY ? message.readUInt32LE(12) : undefined })
    callback(null)
    if (command === COMMANDS.CMD_DATA_WRRQ) {
      const size = Buffer.alloc(5)
      size.writeUInt32LE(4, 1)
      setImmediate(() => socket.emit('message', makeUDPReply(COMMANDS.CMD_PREPARE_DATA, 3, size)))
    } else if (command === COMMANDS.CMD_DATA_RDY) {
      setImmediate(() => {
        socket.emit('message', makeUDPReply(COMMANDS.CMD_ACK_OK))
        socket.emit('message', makeUDPReply(COMMANDS.CMD_DATA, 3, Buffer.from([4, 0, 0, 0])))
      })
    }
  }
  udp.socket = socket
  const result = await udp.readWithBuffer(Buffer.from([1, 13, 0, 0]))
  assert.equal(result.err, null)
  assert.deepEqual([...result.data], [4, 0, 0, 0])
  assert.deepEqual(requests.map(request => request.command), [COMMANDS.CMD_DATA_WRRQ, COMMANDS.CMD_DATA_RDY])
  assert.equal(requests[1].size, 4)
})

test('mock device completes handshake and transfers the known 1.2 MB payload in chunks', async t => {
  const expectedSize = 1_224_764
  const transfer = Buffer.allocUnsafe(expectedSize)
  for (let i = 0; i < transfer.length; i++) transfer[i] = (i * 31) & 0xff
  const server = net.createServer(socket => {
    const parser = new TcpFrameParser()
    socket.on('data', data => {
      for (const request of parser.push(data)) {
        const command = request.readUInt16LE(PROTOCOL.TCP_PREFIX_LEN)
        const reqData = request.subarray(PROTOCOL.TCP_FULL_HEADER_LEN)
        if (command === COMMANDS.CMD_CONNECT || command === COMMANDS.CMD_EXIT) {
          socket.write(makeFrame(COMMANDS.CMD_ACK_OK, Buffer.alloc(0), 123, 1))
        } else if (command === COMMANDS.CMD_DATA_WRRQ) {
          const size = Buffer.alloc(5)
          size.writeUInt32LE(expectedSize, 1)
          socket.write(makeFrame(COMMANDS.CMD_PREPARE_DATA, size, 123, 2))
        } else if (command === COMMANDS.CMD_DATA_RDY) {
          const start = reqData.readUInt32LE(0)
          const requested = reqData.readUInt32LE(4)
          const chunk = transfer.subarray(start, start + requested)
          const response = makeFrame(COMMANDS.CMD_DATA, chunk, 123, 3)
          socket.write(response.subarray(0, 5))
          setImmediate(() => socket.write(response.subarray(5)))
        }
      }
    })
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))

  const tcp = new ZKLibTCP('127.0.0.1', server.address().port, 2000, undefined, 'utf8', { chunkSize: 8192 })
  await tcp.createSocket()
  assert.equal(await tcp.connect(), true)
  const result = await tcp.readWithBuffer(Buffer.from([1, 13, 0, 0]))
  assert.equal(result.err, null)
  assert.equal(result.data.length, expectedSize)
  assert.deepEqual(result.data, transfer)
  await tcp.disconnect()
})

test('TCP chunk read accepts a legacy CMD_PREPARE_DATA acknowledgement before each data frame', async t => {
  const transfer = Buffer.alloc(9000)
  for (let i = 0; i < transfer.length; i++) transfer[i] = (i * 17) & 0xff

  const server = net.createServer(socket => {
    const parser = new TcpFrameParser()
    socket.on('data', data => {
      for (const request of parser.push(data)) {
        const command = request.readUInt16LE(PROTOCOL.TCP_PREFIX_LEN)
        const reqData = request.subarray(PROTOCOL.TCP_FULL_HEADER_LEN)
        if (command === COMMANDS.CMD_CONNECT || command === COMMANDS.CMD_EXIT) {
          socket.write(makeFrame(COMMANDS.CMD_ACK_OK, Buffer.alloc(0), 123, 1))
        } else if (command === COMMANDS.CMD_DATA_WRRQ) {
          const size = Buffer.alloc(5)
          size.writeUInt32LE(transfer.length, 1)
          socket.write(makeFrame(COMMANDS.CMD_PREPARE_DATA, size, 123, 2))
        } else if (command === COMMANDS.CMD_DATA_RDY) {
          const start = reqData.readUInt32LE(0)
          const requested = reqData.readUInt32LE(4)
          const chunk = transfer.subarray(start, start + requested)
          socket.write(Buffer.concat([
            makeFrame(COMMANDS.CMD_PREPARE_DATA),
            makeFrame(COMMANDS.CMD_DATA, chunk, 123, 3),
          ]))
        }
      }
    })
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))

  const tcp = new ZKLibTCP('127.0.0.1', server.address().port, 500, undefined, 'utf8', { chunkSize: 8192 })
  await tcp.createSocket()
  assert.equal(await tcp.connect(), true)
  const result = await tcp.readWithBuffer(Buffer.from([1, 13, 0, 0]))
  assert.equal(result.err, null)
  assert.deepEqual(result.data, transfer)
  await tcp.disconnect()
})

test('TCP chunk read accepts CMD_ACK_OK before data without counting it as attendance bytes', async t => {
  const transfer = Buffer.alloc(9000)
  for (let i = 0; i < transfer.length; i++) transfer[i] = (i * 23) & 0xff
  const server = net.createServer(socket => {
    const parser = new TcpFrameParser()
    socket.on('data', data => {
      for (const request of parser.push(data)) {
        const command = request.readUInt16LE(PROTOCOL.TCP_PREFIX_LEN)
        const reqData = request.subarray(PROTOCOL.TCP_FULL_HEADER_LEN)
        if (command === COMMANDS.CMD_CONNECT || command === COMMANDS.CMD_EXIT) {
          socket.write(makeFrame(COMMANDS.CMD_ACK_OK, Buffer.alloc(0), 123, 1))
        } else if (command === COMMANDS.CMD_DATA_WRRQ) {
          const size = Buffer.alloc(5)
          size.writeUInt32LE(transfer.length, 1)
          socket.write(makeFrame(COMMANDS.CMD_PREPARE_DATA, size, 123, 2))
        } else if (command === COMMANDS.CMD_DATA_RDY) {
          const start = reqData.readUInt32LE(0)
          const requested = reqData.readUInt32LE(4)
          const chunk = transfer.subarray(start, start + requested)
          socket.write(Buffer.concat([
            makeFrame(COMMANDS.CMD_ACK_OK, Buffer.alloc(0), 123, 3),
            makeFrame(COMMANDS.CMD_DATA, chunk, 123, 4),
          ]))
        }
      }
    })
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))

  const tcp = new ZKLibTCP('127.0.0.1', server.address().port, 500, undefined, 'utf8', { chunkSize: 8192 })
  await tcp.createSocket()
  assert.equal(await tcp.connect(), true)
  const result = await tcp.readWithBuffer(Buffer.from([1, 13, 0, 0]))
  assert.equal(result.err, null)
  assert.deepEqual(result.data, transfer)
  await tcp.disconnect()
})

test('TCP chunk read still reports incomplete transfer when ACK_OK is never followed by data', async t => {
  const server = net.createServer(socket => {
    const parser = new TcpFrameParser()
    socket.on('data', data => {
      for (const request of parser.push(data)) {
        const command = request.readUInt16LE(PROTOCOL.TCP_PREFIX_LEN)
        if (command === COMMANDS.CMD_CONNECT || command === COMMANDS.CMD_EXIT) {
          socket.write(makeFrame(COMMANDS.CMD_ACK_OK, Buffer.alloc(0), 123, 1))
        } else if (command === COMMANDS.CMD_DATA_WRRQ) {
          const size = Buffer.alloc(5)
          size.writeUInt32LE(4, 1)
          socket.write(makeFrame(COMMANDS.CMD_PREPARE_DATA, size, 123, 2))
        } else if (command === COMMANDS.CMD_DATA_RDY) {
          socket.write(makeFrame(COMMANDS.CMD_ACK_OK, Buffer.alloc(0), 123, 3))
        }
      }
    })
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))

  const tcp = new ZKLibTCP('127.0.0.1', server.address().port, 30, undefined, 'utf8', {
    chunkSize: 8192, transferTimeout: 100,
  })
  await tcp.createSocket()
  assert.equal(await tcp.connect(), true)
  const result = await tcp.readWithBuffer(Buffer.from([1, 13, 0, 0]))
  assert.equal(result.data.length, 0)
  assert.equal(result.err.code, 'DATA_TRANSFER_TIMEOUT')
  await tcp.disconnect()
})

test('getInfo validates response length before reading fixed offsets', async () => {
  const tcp = new ZKLibTCP('127.0.0.1')
  tcp.executeCmd = async () => makeFrame(COMMANDS.CMD_ACK_OK).subarray(PROTOCOL.TCP_PREFIX_LEN)
  await assert.rejects(tcp.getInfo(), { code: 'INVALID_RESPONSE_LENGTH' })
})

test('getInfo keeps its successful shape and values', async () => {
  const tcp = new ZKLibTCP('127.0.0.1')
  const data = Buffer.alloc(76)
  data.writeUInt16LE(COMMANDS.CMD_ACK_OK, 0)
  data.writeUInt32LE(12, FREE_SIZES_OFFSETS.USER_COUNT)
  data.writeUInt32LE(34, FREE_SIZES_OFFSETS.LOG_COUNT)
  data.writeUInt32LE(5000, FREE_SIZES_OFFSETS.LOG_CAPACITY)
  tcp.executeCmd = async () => data
  assert.deepEqual(await tcp.getInfo(), { userCounts: 12, logCounts: 34, logCapacity: 5000 })
})

test('firmware parsing strips protocol control bytes and rejects an empty ACK', async () => {
  const tcp = new ZKLibTCP('127.0.0.1')
  const valid = Buffer.alloc(8 + 32)
  valid.writeUInt16LE(COMMANDS.CMD_ACK_OK, 0)
  valid.write('\x07  B\x15\x03Ver 6.60 Aug 19 2021', 8, 'utf8')
  tcp.executeCmd = async () => valid
  assert.equal(await tcp.getFirmwareVersion(), 'Ver 6.60 Aug 19 2021')
  tcp.executeCmd = async () => { const empty = Buffer.alloc(8); empty.writeUInt16LE(COMMANDS.CMD_ACK_OK); return empty }
  await assert.rejects(tcp.getFirmwareVersion(), { code: 'INVALID_FIRMWARE_RESPONSE' })
})

test('ZKError JSON serialization preserves the underlying error and context', () => {
  const wrapped = new ZKError(Object.assign(new Error('broken reply'), {
    code: 'INVALID_PACKET', responseCommandId: 2001,
  }), '[TCP] getInfo', '192.0.2.4')
  const json = JSON.parse(JSON.stringify(wrapped))
  assert.equal(json.err.message, 'broken reply')
  assert.equal(json.err.code, 'INVALID_PACKET')
  assert.equal(json.ip, '192.0.2.4')
  assert.equal(wrapped.responseCommandId, 2001)
})
