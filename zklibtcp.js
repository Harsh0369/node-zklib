/**
 * TCP transport for the ZK protocol client.
 *
 * Implements the same operation surface as zklibudp.js but over a streamed
 * net.Socket connection. Owns sessionId/replyId state, reassembles fragmented
 * frames, and requests large replies in configurable chunks. Operations require
 * a successful connect(); pre-connect commands are rejected.
 */
const net = require('net')
const timeParser = require('./timeParser');

const {
  MAX_CHUNK,
  COMMANDS,
  REQUEST_DATA,
  PROTOCOL,
  PACKET_SIZES,
  FREE_SIZES_OFFSETS,
  TIMEOUTS,
} = require('./constants')
const {
  createTCPHeader,
  exportErrorMessage,
  removeTcpHeader,
  decodeUserData72,
  decodeRecordData40,
  decodeRecordRealTimeLog52,
  isEventPacketTCP,
  decodeTCPHeader,
  decodeUDPHeader,
  makeCommKey,
} = require('./utils')
const { TcpFrameParser } = require('./tcpFrameParser')

const { log } = require('./helpers/errorLog');
const { ZKError } = require('./zkerror');

class ZKLibTCP {
  is_connect = false;

  constructor(ip, port = 4370, timeout = 10000, comm_code = undefined, encoding = 'UTF-8', options = {}) {
    this.ip = ip
    this.port = port
    this.timeout = timeout
    const configuredChunkSize = options && options.chunkSize
    this.chunkSize = Number.isInteger(configuredChunkSize) && configuredChunkSize >= 512 && configuredChunkSize <= MAX_CHUNK
      ? configuredChunkSize
      : 8192
    this.sessionId = null
    this.replyId = 0
    this.socket = null
    this.comm_code = comm_code
    this.encoding = encoding
    this.transferTimeout = Number.isFinite(options?.transferTimeout) && options.transferTimeout > 0
      ? options.transferTimeout
      : 15 * 60 * 1000
    this.connectionTimeout = Number.isFinite(options?.connectionTimeout) && options.connectionTimeout > 0
      ? options.connectionTimeout
      : TIMEOUTS.CONNECT
    this.logger = typeof options?.logger === 'function' ? options.logger : null
    this.debugProtocol = options?.debugProtocol === true
    this._frameParser = new TcpFrameParser()
    this._frameQueue = []
    this._frameWaiters = []
    this._eventCallbacks = new Set()
    this._operationQueue = Promise.resolve()
    this._socketFailure = null
    this._cbClose = null
    this._cbError = null
    this._errorCallbackReported = false
    this._onData = data => this._handleSocketData(data)
    this._onError = error => this._handleSocketError(error)
    this._onClose = hadError => this._handleSocketClose(hadError)
  }

  _diagnostic(event, details = {}) {
    if (!this.logger) return
    try {
      this.logger(event, {
        ip: this.ip,
        port: this.port,
        transport: 'tcp',
        ...details,
      })
    } catch (err) {
      log(`[TCP][DIAGNOSTIC] ${err?.message || err}`)
    }
  }

  _runExclusive(operation) {
    const result = this._operationQueue.then(operation, operation)
    this._operationQueue = result.then(() => undefined, () => undefined)
    return result
  }

  _handleSocketData(data) {
    let frames
    try {
      frames = this._frameParser.push(data)
    } catch (error) {
      this._diagnostic('malformed-packet', {
        code: error.code,
        message: error.message,
        responseLength: data?.length,
        ...(this.debugProtocol ? { headerHex: error.headerHex } : {}),
      })
      this._failFrameWaiters(error)
      this.socket?.destroy()
      return
    }

    for (const frame of frames) {
      let header
      try {
        header = decodeTCPHeader(frame)
      } catch (error) {
        this._failFrameWaiters(error)
        this.socket?.destroy()
        return
      }

      this._diagnostic('device-command-response', {
        ...(this._frameWaiters[0]?.metadata || {}),
        responseCommandId: header.commandId,
        responseCommandName: exportErrorMessage(header.commandId),
        sessionId: header.sessionId,
        replyId: header.replyId,
        responseLength: frame.length,
        declaredPacketLength: header.payloadSize,
        ...(this.debugProtocol ? { headerHex: frame.subarray(0, PROTOCOL.TCP_FULL_HEADER_LEN).toString('hex') } : {}),
      })

      if (isEventPacketTCP(frame)) {
        for (const callback of this._eventCallbacks) {
          try {
            if (frame.length >= PROTOCOL.TCP_FULL_HEADER_LEN + PACKET_SIZES.REALTIME_LOG_TCP) {
              callback(decodeRecordRealTimeLog52(frame))
            }
          } catch (error) {
            this._diagnostic('realtime-event-decode-failed', { message: error?.message || String(error) })
          }
        }
        continue
      }

      const waiter = this._frameWaiters.shift()
      if (waiter) {
        waiter.resolve(frame)
      } else if (this._frameQueue.length < 16) {
        this._frameQueue.push(frame)
      } else {
        this._diagnostic('unexpected-response-dropped', {
          responseCommandId: header.commandId,
          responseLength: frame.length,
        })
      }
    }
  }

  _failFrameWaiters(error) {
    this._socketFailure = error
    for (const waiter of this._frameWaiters.splice(0)) waiter.reject(error)
    this._frameQueue.length = 0
  }

  _handleSocketError(error) {
    this._diagnostic('socket-error', { code: error.code, message: error.message })
    this._notifySocketError(error)
    this._failFrameWaiters(error)
  }

  _notifySocketError(error) {
    if (this._errorCallbackReported) return
    this._errorCallbackReported = true
    try { this._cbError && this._cbError(error) } catch (callbackError) {
      this._diagnostic('error-callback-failed', { message: callbackError?.message || String(callbackError) })
    }
  }

  _handleSocketClose(hadError) {
    const error = Object.assign(new Error('Socket disconnected unexpectedly'), {
      code: 'SOCKET_DISCONNECTED',
      hadError: Boolean(hadError),
    })
    this._failFrameWaiters(error)
    this.is_connect = false
    this.sessionId = null
    if (this.socket) {
      this.socket.removeListener('data', this._onData)
      this.socket.removeListener('error', this._onError)
      this.socket.removeListener('close', this._onClose)
    }
    this.socket = null
    this._frameParser.reset()
    this._eventCallbacks.clear()
    this._diagnostic('socket-disconnected', { hadError: Boolean(hadError) })
    try { this._cbClose && this._cbClose('tcp') } catch (error) {
      this._diagnostic('close-callback-failed', { message: error?.message || String(error) })
    }
    this._cbClose = null
    this._cbError = null
  }

  _nextFrame(timeout, operation, metadata = {}) {
    if (this._frameQueue.length) {
      const ready = Promise.resolve(this._frameQueue.shift())
      ready.waiter = null
      return ready
    }
    if (this._socketFailure) {
      const failed = Promise.reject(this._socketFailure)
      failed.waiter = null
      return failed
    }

    let registeredWaiter
    const promise = new Promise((resolve, reject) => {
      const waiter = registeredWaiter = {
        metadata,
        resolve: frame => {
          clearTimeout(waiter.timer)
          resolve(frame)
        },
        reject: error => {
          clearTimeout(waiter.timer)
          reject(error)
        },
        timer: null,
      }
      waiter.timer = setTimeout(() => {
        const index = this._frameWaiters.indexOf(waiter)
        if (index >= 0) this._frameWaiters.splice(index, 1)
        const error = Object.assign(new Error(`${operation} timed out waiting for a device response`), {
          code: operation === 'data transfer' ? 'DATA_TRANSFER_TIMEOUT' : (operation === 'initial data response' ? 'DATA_RESPONSE_TIMEOUT' : 'COMMAND_RESPONSE_TIMEOUT'),
          operation,
          retryable: true,
          ...metadata,
        })
        this._diagnostic('command-timeout', { ...metadata, operation, code: error.code })
        reject(error)
      }, timeout)
      this._frameWaiters.push(waiter)
    })
    promise.waiter = registeredWaiter
    return promise
  }

  async _sendAndWait(message, timeout, operation, metadata = {}) {
    const socket = this.socket
    if (!socket || socket.destroyed) {
      throw Object.assign(new Error('TCP socket is not connected'), { code: 'SOCKET_DISCONNECTED', operation, ...metadata })
    }

    const framePromise = this._nextFrame(timeout, operation, metadata)
    framePromise.catch(() => {})
    const waiter = framePromise.waiter
    try {
      await new Promise((resolve, reject) => {
        socket.write(message, error => error ? reject(Object.assign(new Error(`TCP write failed: ${error.message}`), {
          code: 'SOCKET_WRITE_FAILED', originalCode: error.code, cause: error,
          operation, ...metadata,
        })) : resolve())
      })
    } catch (error) {
      const waiterIndex = this._frameWaiters.indexOf(waiter)
      if (waiterIndex >= 0) this._frameWaiters.splice(waiterIndex, 1)[0].reject(error)
      throw error
    }
    return framePromise
  }


  createSocket(cbError, cbClose) {
    return new Promise((resolve, reject) => {
      if (this.socket && !this.socket.destroyed) return reject(Object.assign(new Error('TCP socket is already open'), { code: 'SOCKET_ALREADY_CONNECTED' }))
      const socket = new net.Socket()
      this.socket = socket
      this._cbClose = cbClose
      this._cbError = cbError
      this._errorCallbackReported = false
      this._frameParser.reset()
      this._frameQueue.length = 0
      this._socketFailure = null
      socket.on('data', this._onData)
      socket.on('error', this._onError)
      socket.on('close', this._onClose)
      let settled = false
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        const error = Object.assign(new Error(`TCP connection to ${this.ip}:${this.port} timed out`), {
          code: 'CONNECTION_TIMEOUT', ip: this.ip, port: this.port, transport: 'tcp',
        })
        this._notifySocketError(error)
        socket.destroy(error)
        reject(error)
      }, this.connectionTimeout)
      socket.once('connect', () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        this._diagnostic('socket-connected')
        resolve(socket)
      })
      socket.once('error', error => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        if (!error.code) error.code = 'SOCKET_ERROR'
        this._notifySocketError(error)
        reject(error)
      })
      socket.connect(this.port, this.ip)
    })
  }


  async connect() {
    const reply = await this.executeCmd(COMMANDS.CMD_CONNECT, '')
    const handshake = this._decodeReply(reply, COMMANDS.CMD_CONNECT)
    if (handshake.commandId === COMMANDS.CMD_ACK_OK) {
      this.is_connect = true
      this._diagnostic('protocol-handshake-succeeded', { responseCommandId: handshake.commandId })
      return true
    }
    if (handshake.commandId === COMMANDS.CMD_ACK_UNAUTH) {
      this._diagnostic('authentication-required', { responseCommandId: handshake.commandId })
      if (this.comm_code === undefined || this.comm_code === null || this.comm_code === 0) {
        throw Object.assign(new Error('Device requires a communication key'), {
          code: 'AUTHENTICATION_REQUIRED', ip: this.ip, port: this.port, transport: 'tcp',
          operation: 'connect', requestCommandId: COMMANDS.CMD_CONNECT,
          responseCommandId: handshake.commandId,
        })
      }
      const authReply = await this.executeCmd(COMMANDS.CMD_AUTH, makeCommKey(this.comm_code, this.sessionId))
      const auth = this._decodeReply(authReply, COMMANDS.CMD_AUTH)
      if (auth.commandId !== COMMANDS.CMD_ACK_OK) {
        throw this._responseError(auth, COMMANDS.CMD_AUTH, 'AUTHENTICATION_FAILED')
      }
      this.is_connect = true
      this._diagnostic('authentication-succeeded', { responseCommandId: auth.commandId })
      return true
    }
    throw this._responseError(handshake, COMMANDS.CMD_CONNECT, 'DEVICE_CONNECTION_REJECTED')
  }


  closeSocket() {
    return new Promise((resolve, reject) => {
      const socket = this.socket
      this.is_connect = false
      this.sessionId = null
      this._frameParser.reset()
      this._frameQueue.length = 0
      this._failFrameWaiters(Object.assign(new Error('Socket closed'), { code: 'SOCKET_DISCONNECTED' }))
      if (!socket || socket.destroyed) {
        this.socket = null
        return resolve(true)
      }
      let settled = false
      const finish = () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolve(true)
      }
      const timer = setTimeout(() => {
        socket.destroy()
        finish()
      }, TIMEOUTS.CLOSE_SOCKET)
      socket.once('close', finish)
      socket.end()
    })
  }

  writeMessage(msg, connect) {
    const timeout = connect ? TIMEOUTS.CONNECT : (this.timeout || TIMEOUTS.CHUNK_TCP)
    const requestCommandId = msg?.length >= PROTOCOL.TCP_FULL_HEADER_LEN ? msg.readUInt16LE(PROTOCOL.TCP_PREFIX_LEN) : undefined
    return this._sendAndWait(msg, timeout, connect ? 'protocol handshake' : 'command response', { requestCommandId })
  }

  requestData(msg) {
    const command = msg?.length >= PROTOCOL.TCP_FULL_HEADER_LEN ? msg.readUInt16LE(PROTOCOL.TCP_PREFIX_LEN) : undefined
    const operation = command === COMMANDS.CMD_DATA_WRRQ ? 'initial data response' : 'command response'
    return this._sendAndWait(msg, this.timeout || TIMEOUTS.CHUNK_TCP, operation, { requestCommandId: command })
  }


  /**
   * 
   * @param {*} command 
   * @param {*} data 
   * 
   * 
   * reject error when command fail and resolve data when success
   */

  _decodeReply(reply, requestCommandId) {
    if (!Buffer.isBuffer(reply) || reply.length < PROTOCOL.ZK_HEADER_LEN) {
      throw Object.assign(new Error('Device response is shorter than the protocol header'), {
        code: 'INVALID_RESPONSE_LENGTH', requestCommandId,
        expectedResponseLength: PROTOCOL.ZK_HEADER_LEN,
        responseLength: Buffer.isBuffer(reply) ? reply.length : 0,
      })
    }
    return decodeUDPHeader(reply)
  }

  _responseError(header, requestCommandId, code = 'DEVICE_COMMAND_REJECTED') {
    const responseCommandName = exportErrorMessage(header.commandId)
    const message = `Device rejected ${exportErrorMessage(requestCommandId)} with ${responseCommandName} (${header.commandId})`
    return Object.assign(new Error(message), {
      code,
      ip: this.ip,
      port: this.port,
      transport: 'tcp',
      operation: exportErrorMessage(requestCommandId),
      requestCommandId,
      requestCommandName: exportErrorMessage(requestCommandId),
      responseCommandId: header.commandId,
      responseCommandName,
      sessionId: header.sessionId,
      replyId: header.replyId,
      retryable: false,
    })
  }

  executeCmd(command, data = '') {
    return this._runExclusive(() => this._executeCmd(command, data))
  }

  async _executeCmd(command, data = '') {
    if (![COMMANDS.CMD_CONNECT, COMMANDS.CMD_AUTH, COMMANDS.CMD_EXIT].includes(command) && !this.is_connect) {
      throw new ZKError(Object.assign(new Error('NOT_CONNECTED'), { code: 'NOT_CONNECTED' }), exportErrorMessage(command), this.ip)
    }
    if (command === COMMANDS.CMD_CONNECT) {
      this.sessionId = 0
      this.replyId = 0
    } else {
      this.replyId++
    }
    const frame = createTCPHeader(command, this.sessionId || 0, this.replyId, data)
    const replyFrame = await this.writeMessage(frame, command === COMMANDS.CMD_CONNECT || command === COMMANDS.CMD_EXIT || command === COMMANDS.CMD_AUTH)
    const reply = removeTcpHeader(replyFrame)
    const header = this._decodeReply(reply, command)
    if (command === COMMANDS.CMD_CONNECT) this.sessionId = header.sessionId
    this._diagnostic('command-response', {
      requestCommandId: command,
      requestCommandName: exportErrorMessage(command),
      responseCommandId: header.commandId,
      responseCommandName: exportErrorMessage(header.commandId),
      responseLength: replyFrame.length,
    })
    return reply
  }

  sendChunkRequest(start, size, timeout = this.timeout || TIMEOUTS.CHUNK_TCP) {
    this.replyId++
    const reqData = Buffer.alloc(8)
    reqData.writeUInt32LE(start, 0)
    reqData.writeUInt32LE(size, 4)
    const buf = createTCPHeader(COMMANDS.CMD_DATA_RDY, this.sessionId, this.replyId, reqData)
    const metadata = { requestCommandId: COMMANDS.CMD_DATA_RDY, chunkOffset: start, expectedLength: size }
    const deadline = Date.now() + timeout

    return this._sendAndWait(buf, timeout, 'data transfer', metadata).then(async frame => {
      // Some older ESSL/ZKTeco-compatible firmware answers READ_BUFFER with a
      // CMD_PREPARE_DATA marker before sending the requested CMD_DATA frame.
      // Treat it as an intermediate acknowledgement and keep waiting for the
      // actual chunk, instead of reporting a false device rejection.
      while (Buffer.isBuffer(frame) && frame.length >= PROTOCOL.TCP_FULL_HEADER_LEN) {
        const response = frame.subarray(PROTOCOL.TCP_PREFIX_LEN)
        const header = this._decodeReply(response, COMMANDS.CMD_DATA_RDY)
        // A few legacy terminals acknowledge each CMD_DATA_RDY with ACK_OK
        // before returning the requested CMD_DATA payload. Keep waiting for the
        // payload; an ACK is never counted as transferred attendance bytes.
        if (![COMMANDS.CMD_PREPARE_DATA, COMMANDS.CMD_ACK_OK].includes(header.commandId)) return frame

        this._diagnostic(header.commandId === COMMANDS.CMD_ACK_OK ? 'data-chunk-ack' : 'data-chunk-prepare-ack', {
          chunkOffset: start,
          responseCommandId: header.commandId,
          responseLength: frame.length,
        })
        const remainingTimeout = deadline - Date.now()
        if (remainingTimeout <= 0) {
          throw Object.assign(new Error(`Timed out waiting for data after ${exportErrorMessage(header.commandId)} acknowledgement`), {
            code: 'DATA_TRANSFER_TIMEOUT', retryable: true, ...metadata,
          })
        }
        frame = await this._nextFrame(remainingTimeout, 'data transfer', metadata)
      }
      return frame
    })
  }


  /**
   * 
   * @param {*} reqData - indicate the type of data that need to receive ( user or attLog)
   * @param {*} cb - callback is triggered when receiving packets
   * 
   * readWithBuffer will reject error if it'wrong when starting request data 
   * readWithBuffer will return { data: replyData , err: Error } when receiving requested data
   */
  readWithBuffer(reqData, cb = null) {
    return this._runExclusive(() => this._readWithBuffer(reqData, cb))
  }

  async _readWithBuffer(reqData, cb = null) {
    this.replyId++
    const request = createTCPHeader(COMMANDS.CMD_DATA_WRRQ, this.sessionId, this.replyId, reqData)
    const responseFrame = await this.requestData(request)
    if (!Buffer.isBuffer(responseFrame) || responseFrame.length < PROTOCOL.TCP_FULL_HEADER_LEN) {
      throw Object.assign(new Error('Initial data response is incomplete'), {
        code: 'INVALID_RESPONSE_LENGTH', responseLength: responseFrame?.length || 0,
        expectedResponseLength: PROTOCOL.TCP_FULL_HEADER_LEN,
      })
    }

    const response = responseFrame.subarray(PROTOCOL.TCP_PREFIX_LEN)
    const header = this._decodeReply(response, COMMANDS.CMD_DATA_WRRQ)
    if (header.commandId === COMMANDS.CMD_DATA) {
      return { data: response.subarray(PROTOCOL.ZK_HEADER_LEN), mode: 8, err: null }
    }
    if (![COMMANDS.CMD_ACK_OK, COMMANDS.CMD_PREPARE_DATA].includes(header.commandId)) {
      throw this._responseError(header, COMMANDS.CMD_DATA_WRRQ)
    }

    const payload = response.subarray(PROTOCOL.ZK_HEADER_LEN)
    if (payload.length < 5) {
      throw Object.assign(new Error('Data preparation response does not include a complete size field'), {
        code: 'INVALID_RESPONSE_LENGTH', responseLength: payload.length,
        expectedResponseLength: 5, requestCommandId: COMMANDS.CMD_DATA_WRRQ,
        responseCommandId: header.commandId,
      })
    }
    const size = payload.readUIntLE(1, 4)
    const MAX_TRANSFER_SIZE = 128 * 1024 * 1024
    if (size > MAX_TRANSFER_SIZE) {
      throw Object.assign(new Error(`Device announced an unsupported transfer size (${size} bytes)`), {
        code: 'PACKET_TOO_LARGE', announcedLength: size, maxLength: MAX_TRANSFER_SIZE,
      })
    }
    this._diagnostic('data-transfer-started', { announcedLength: size, chunkSize: this.chunkSize })
    if (size === 0) return { data: Buffer.alloc(4), mode: 8, err: null }

    const output = Buffer.allocUnsafe(size)
    const started = Date.now()
    let received = 0
    while (received < size) {
      if (Date.now() - started >= this.transferTimeout) {
        const error = Object.assign(new Error(`Data transfer timed out after receiving ${received} of ${size} bytes`), {
          code: 'DATA_TRANSFER_TIMEOUT', receivedLength: received, expectedLength: size, retryable: true,
        })
        return { data: output.subarray(0, received), mode: 8, err: error }
      }
      const expected = Math.min(this.chunkSize, size - received)
      let frame
      try {
        const remainingTimeout = Math.max(1, this.transferTimeout - (Date.now() - started))
        frame = await this.sendChunkRequest(received, expected, Math.min(this.timeout || TIMEOUTS.CHUNK_TCP, remainingTimeout))
      } catch (error) {
        this._diagnostic('data-transfer-failed', { receivedLength: received, expectedLength: size, code: error.code })
        return { data: output.subarray(0, received), mode: 8, err: error }
      }
      if (frame.length < PROTOCOL.TCP_FULL_HEADER_LEN) {
        const error = Object.assign(new Error('Device returned a truncated data chunk'), {
          code: 'INVALID_RESPONSE_LENGTH', responseLength: frame.length,
          expectedResponseLength: PROTOCOL.TCP_FULL_HEADER_LEN,
        })
        return { data: output.subarray(0, received), mode: 8, err: error }
      }
      const chunkResponse = frame.subarray(PROTOCOL.TCP_PREFIX_LEN)
      const chunkHeader = this._decodeReply(chunkResponse, COMMANDS.CMD_DATA_RDY)
      if (chunkHeader.commandId !== COMMANDS.CMD_DATA) {
        const error = this._responseError(chunkHeader, COMMANDS.CMD_DATA_RDY)
        return { data: output.subarray(0, received), mode: 8, err: error }
      }
      const chunk = chunkResponse.subarray(PROTOCOL.ZK_HEADER_LEN)
      if (chunk.length !== expected) {
        const error = Object.assign(new Error(`Device returned ${chunk.length} bytes for a ${expected}-byte chunk`), {
          code: 'INCOMPLETE_DATA_TRANSFER', receivedLength: received + chunk.length,
          expectedLength: size, chunkOffset: received, expectedChunkLength: expected,
          receivedChunkLength: chunk.length, retryable: true,
        })
        return { data: output.subarray(0, received), mode: 8, err: error }
      }
      chunk.copy(output, received)
      received += chunk.length
      try { cb && cb(received, size) } catch (error) {
        this._diagnostic('progress-callback-failed', { message: error?.message || String(error) })
      }
      this._diagnostic('data-chunk-received', { receivedLength: received, announcedLength: size, chunkLength: chunk.length })
    }
    return { data: output, mode: 8, err: null }
  }


  /**
   *  reject error when starting request data
   *  return { data: users, err: Error } when receiving requested data
   */
  getUsers() {
    return this._runExclusive(async () => {
    if (this.socket) await this._executeCmd(COMMANDS.CMD_FREE_DATA, '')
    const data = await this._readWithBuffer(REQUEST_DATA.GET_USERS)
    if (this.socket) await this._executeCmd(COMMANDS.CMD_FREE_DATA, '')
    // TCP firmwares emit 72-byte user records. The first 4 bytes of the reply
    // payload are a count header — skip them before record parsing.
    const recordSize = PACKET_SIZES.USER_TCP

    if (!Buffer.isBuffer(data.data) || data.data.length < 4) {
      return { data: [], err: data.err || Object.assign(new Error('User data response is shorter than its count header'), { code: 'INVALID_RESPONSE_LENGTH', responseLength: data.data?.length || 0, expectedResponseLength: 4 }) }
    }
    let userData = data.data.subarray(4)
    const users = []

    while (userData.length >= recordSize) {
      users.push(decodeUserData72(userData.subarray(0, recordSize)))
      userData = userData.subarray(recordSize)
    }
    const err = data.err || (userData.length ? Object.assign(new Error(`User data has ${userData.length} trailing bytes; record size is ${recordSize}`), { code: 'INCOMPLETE_DATA_TRANSFER', trailingBytes: userData.length, recordSize }) : null)
    return { data: users, err }
    })
  }


  /**
   * 
   * @param {*} ip 
   * @param {*} callbackInProcess  
   *  reject error when starting request data
   *  return { data: records, err: Error } when receiving requested data
   */

  getAttendances(callbackInProcess = () => { }) {
    return this._runExclusive(async () => {
    if (this.socket) await this._executeCmd(COMMANDS.CMD_FREE_DATA, '')
    const data = await this._readWithBuffer(REQUEST_DATA.GET_ATTENDANCE_LOGS, callbackInProcess)
    if (this.socket) await this._executeCmd(COMMANDS.CMD_FREE_DATA, '')

    // First 4 bytes of payload = count header; remainder is fixed-width records.
    const recordSize = PACKET_SIZES.ATT_LOG_TCP

    if (!Buffer.isBuffer(data.data) || data.data.length < 4) {
      return { data: [], err: data.err || Object.assign(new Error('Attendance response is shorter than its count header'), { code: 'INVALID_RESPONSE_LENGTH', responseLength: data.data?.length || 0, expectedResponseLength: 4 }) }
    }
    let recordData = data.data.subarray(4)
    const records = []
    while (recordData.length >= recordSize) {
      const record = decodeRecordData40(recordData.subarray(0, recordSize))
      records.push({ ...record, ip: this.ip })
      recordData = recordData.subarray(recordSize)
    }

    const err = data.err || (recordData.length ? Object.assign(new Error(`Attendance data has ${recordData.length} trailing bytes; record size is ${recordSize}`), { code: 'INCOMPLETE_DATA_TRANSFER', trailingBytes: recordData.length, recordSize }) : null)
    return { data: records, err }
    })
  }

  async getTime() {
		const time = await this.executeCmd(COMMANDS.CMD_GET_TIME, '')
    const header = this._decodeReply(time, COMMANDS.CMD_GET_TIME)
    if (header.commandId !== COMMANDS.CMD_ACK_OK) throw this._responseError(header, COMMANDS.CMD_GET_TIME)
    if (time.length < 12) throw Object.assign(new Error('Device time response is too short'), { code: 'INVALID_RESPONSE_LENGTH', responseLength: time.length, expectedResponseLength: 12 })
		return timeParser.decode(time.readUInt32LE(8))
	}
  
  async freeData() {
    return await this.executeCmd(COMMANDS.CMD_FREE_DATA, '')
  }

  async disableDevice() {
    return await this.executeCmd(COMMANDS.CMD_DISABLEDEVICE, REQUEST_DATA.DISABLE_DEVICE)
  }

  async enableDevice() {
    return await this.executeCmd(COMMANDS.CMD_ENABLEDEVICE, '')
  }

  async disconnect() {
    try {
      await this.executeCmd(COMMANDS.CMD_EXIT, '')
    } catch (err) {

    }
    return await this.closeSocket()
  }

  async getInfo() {
    const data = await this.executeCmd(COMMANDS.CMD_GET_FREE_SIZES, '')
    const header = this._decodeReply(data, COMMANDS.CMD_GET_FREE_SIZES)
    if (header.commandId !== COMMANDS.CMD_ACK_OK && header.commandId !== COMMANDS.CMD_ACK_DATA) {
      throw this._responseError(header, COMMANDS.CMD_GET_FREE_SIZES, header.commandId === COMMANDS.CMD_ACK_ERROR_CMD ? 'UNSUPPORTED_COMMAND' : 'DEVICE_COMMAND_REJECTED')
    }
    const requiredLength = Math.max(FREE_SIZES_OFFSETS.USER_COUNT, FREE_SIZES_OFFSETS.LOG_COUNT, FREE_SIZES_OFFSETS.LOG_CAPACITY) + 4
    if (data.length < requiredLength) {
      throw Object.assign(new Error(`Device information response is ${data.length} bytes; expected at least ${requiredLength}`), {
        code: 'INVALID_RESPONSE_LENGTH', ip: this.ip, port: this.port, transport: 'tcp',
        operation: 'getInfo', requestCommandId: COMMANDS.CMD_GET_FREE_SIZES,
        responseCommandId: header.commandId, responseLength: data.length,
        expectedResponseLength: requiredLength,
      })
    }
    return {
      userCounts: data.readUIntLE(FREE_SIZES_OFFSETS.USER_COUNT, 4),
      logCounts: data.readUIntLE(FREE_SIZES_OFFSETS.LOG_COUNT, 4),
      logCapacity: data.readUIntLE(FREE_SIZES_OFFSETS.LOG_CAPACITY, 4),
    }
  }

  async getFirmwareVersion() {
    const data = await this.executeCmd(COMMANDS.CMD_GET_VERSION, '')
    const header = this._decodeReply(data, COMMANDS.CMD_GET_VERSION)
    if (header.commandId !== COMMANDS.CMD_ACK_OK && header.commandId !== COMMANDS.CMD_ACK_DATA) {
      throw this._responseError(header, COMMANDS.CMD_GET_VERSION, header.commandId === COMMANDS.CMD_ACK_ERROR_CMD ? 'UNSUPPORTED_COMMAND' : 'DEVICE_COMMAND_REJECTED')
    }
    const text = data.subarray(PROTOCOL.ZK_HEADER_LEN).toString(this.encoding)
      .replace(/[\u0000-\u001f\u007f]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
    const versionMatch = text.match(/(?:Ver\s*)?\d+(?:\.\d+)+(?:\s+[A-Za-z].*)?/i)
    if (!versionMatch) {
      throw Object.assign(new Error('Device returned no recognizable firmware version'), {
        code: 'INVALID_FIRMWARE_RESPONSE', ip: this.ip, port: this.port,
        transport: 'tcp', operation: 'getFirmwareVersion',
        requestCommandId: COMMANDS.CMD_GET_VERSION, responseCommandId: header.commandId,
        responseLength: data.length,
      })
    }
    return versionMatch[0].trim()
  }

  async clearAttendanceLog (){
    return await this.executeCmd(COMMANDS.CMD_CLEAR_ATTLOG, '')
  }

  async getRealTimeLogs(cb = () => { }) {
    return this._runExclusive(async () => {
    if (!this.socket || this.socket.destroyed) throw Object.assign(new Error('TCP socket is not connected'), { code: 'SOCKET_DISCONNECTED' })
    this._eventCallbacks.add(cb)
    this.replyId++
    const buf = createTCPHeader(COMMANDS.CMD_REG_EVENT, this.sessionId, this.replyId, REQUEST_DATA.GET_REAL_TIME_EVENT)
    try {
      const frame = await this._sendAndWait(buf, this.timeout || TIMEOUTS.CONNECT, 'command response', { requestCommandId: COMMANDS.CMD_REG_EVENT })
      const header = decodeTCPHeader(frame)
      if (header.commandId !== COMMANDS.CMD_ACK_OK) throw this._responseError(header, COMMANDS.CMD_REG_EVENT)
    } catch (error) {
      this._eventCallbacks.delete(cb)
      throw Object.assign(error, { code: error.code || 'SOCKET_WRITE_FAILED', operation: 'register real-time events' })
    }
    })
  }

}




module.exports = ZKLibTCP
