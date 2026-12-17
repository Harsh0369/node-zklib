/**
 * UDP transport for the ZK protocol client.
 *
 * Parallels zklibtcp.js but talks to the device over dgram. Owns its own
 * sessionId/replyId handshake state and reassembles chunked data replies.
 * UDP firmwares are typically older and use compact (28-byte user, 16-byte
 * attendance) record layouts — see PACKET_SIZES.
 */
const dgram = require('dgram');
const timeParser = require('./timeParser');

const {
  createUDPHeader,
  decodeUserData28,
  decodeRecordData16,
  decodeRecordRealTimeLog18,
  decodeUDPHeader,
  exportErrorMessage,
  isEventPacketUDP,
  makeCommKey,
} = require('./utils')

const {
  MAX_CHUNK,
  REQUEST_DATA,
  COMMANDS,
  PROTOCOL,
  PACKET_SIZES,
  FREE_SIZES_OFFSETS,
  TIMEOUTS,
} = require('./constants')

const { log } = require('./helpers/errorLog')
const { ZKError } = require('./zkerror')

class ZKLibUDP {
  constructor(ip, port, timeout, inport, comm_key) {
    this.ip = ip
    this.port = port
    this.timeout = timeout
    this.socket = null
    this.sessionId = null
    this.replyId = 0
    this.inport = inport
    this.comm_key = comm_key
    // Mirrors zklibtcp's gate — set true after a successful CMD_CONNECT.
    this.is_connect = false
    this._eventCallbacks = new Set()
    this._onRealtimeMessage = data => {
      if (!isEventPacketUDP(data) || data.length !== PACKET_SIZES.REALTIME_LOG_UDP) return
      let record
      try { record = decodeRecordRealTimeLog18(data) } catch (error) {
        log(`[UDP][REALTIME_DECODE] ${error?.message || error}`)
        return
      }
      for (const callback of this._eventCallbacks) {
        try { callback(record) } catch (error) {
          log(`[UDP][REALTIME_CALLBACK] ${error?.message || error}`)
        }
      }
    }
  }

  createSocket(cbError, cbClose) {
    return new Promise((resolve, reject) => {
      this.socket = dgram.createSocket('udp4');
      const socket = this.socket
      socket.on('message', this._onRealtimeMessage)
      let settled = false
      const cleanup = () => {
        socket.removeListener('listening', onListening)
      }
      const onError = err => {
        if (!settled) {
          settled = true
          cleanup()
          reject(err)
        }
        try { cbError && cbError(err) } catch (callbackError) {
          log(`[UDP][ERROR_CALLBACK] ${callbackError?.message || callbackError}`)
        }
      }
      const onListening = () => {
        if (settled) return
        settled = true
        cleanup()
        resolve(socket)
      }
      socket.on('error', onError)
      socket.on('close', () => {
        this.socket = null;
        this.is_connect = false
        this.sessionId = null
        this._eventCallbacks.clear()
        try { cbClose && cbClose('udp') } catch (callbackError) {
          log(`[UDP][CLOSE_CALLBACK] ${callbackError?.message || callbackError}`)
        }
      })
      socket.once('listening', onListening)
      try { socket.bind(this.inport) } catch (err) { onError(err) }

    })
  }

  async connect() {
    const reply = await this.executeCmd(COMMANDS.CMD_CONNECT, '')
    if (!Buffer.isBuffer(reply) || reply.length < PROTOCOL.ZK_HEADER_LEN) {
      throw Object.assign(new Error('UDP handshake response is shorter than the protocol header'), {
        code: 'INVALID_RESPONSE_LENGTH', responseLength: reply?.length || 0,
        expectedResponseLength: PROTOCOL.ZK_HEADER_LEN, ip: this.ip, port: this.port, transport: 'udp',
      })
    }
    const handshake = decodeUDPHeader(reply)
    if (handshake.commandId === COMMANDS.CMD_ACK_OK) {
      this.is_connect = true
      return true
    }
    if (handshake.commandId === COMMANDS.CMD_ACK_UNAUTH) {
      if (this.comm_key === undefined || this.comm_key === null || this.comm_key === 0) {
        throw Object.assign(new Error('Device requires a communication key'), {
          code: 'AUTHENTICATION_REQUIRED', requestCommandId: COMMANDS.CMD_CONNECT,
          responseCommandId: handshake.commandId, ip: this.ip, port: this.port, transport: 'udp',
        })
      }
      const authReply = await this.executeCmd(COMMANDS.CMD_AUTH, makeCommKey(this.comm_key, this.sessionId))
      if (!Buffer.isBuffer(authReply) || authReply.length < PROTOCOL.ZK_HEADER_LEN) {
        throw Object.assign(new Error('UDP authentication response is malformed'), {
          code: 'INVALID_RESPONSE_LENGTH', requestCommandId: COMMANDS.CMD_AUTH,
          responseLength: authReply?.length || 0, expectedResponseLength: PROTOCOL.ZK_HEADER_LEN,
        })
      }
      const auth = decodeUDPHeader(authReply)
      if (auth.commandId !== COMMANDS.CMD_ACK_OK) {
        throw Object.assign(new Error(`Device rejected CMD_AUTH with ${exportErrorMessage(auth.commandId)}`), {
          code: 'AUTHENTICATION_FAILED', requestCommandId: COMMANDS.CMD_AUTH,
          responseCommandId: auth.commandId, ip: this.ip, port: this.port, transport: 'udp',
        })
      }
      this.is_connect = true
      return true
    }
    throw Object.assign(new Error(`Device rejected CMD_CONNECT with ${exportErrorMessage(handshake.commandId)}`), {
      code: 'DEVICE_CONNECTION_REJECTED', requestCommandId: COMMANDS.CMD_CONNECT,
      responseCommandId: handshake.commandId, ip: this.ip, port: this.port, transport: 'udp',
    })
  }


  closeSocket() {
    return new Promise((resolve, reject) => {
      const socket = this.socket
      this.is_connect = false
      this.sessionId = null
      if (!socket) return resolve(true)
      let settled = false
      const finish = () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolve(true)
      }
      const timer = setTimeout(() => {
        try { socket.close() } catch (_) {}
        finish()
      }, TIMEOUTS.CLOSE_SOCKET)
      try { socket.close(finish) } catch (_) { finish() }
    })
  }

  writeMessage(msg, connect) {
    return this._sendAndWait(msg, connect ? TIMEOUTS.CONNECT : (this.timeout || TIMEOUTS.CHUNK_UDP), connect ? 'protocol handshake' : 'command response')
  }

  requestData(msg) {
    return this._sendAndWait(msg, this.timeout || TIMEOUTS.CHUNK_UDP, 'initial data response')
  }

  _sendAndWait(msg, timeout, operation) {
    return new Promise((resolve, reject) => {
      const socket = this.socket
      if (!socket) return reject(Object.assign(new Error('UDP socket is not open'), { code: 'SOCKET_DISCONNECTED', operation }))
      let settled = false
      const cleanup = () => {
        clearTimeout(timer)
        socket.removeListener('message', onMessage)
        socket.removeListener('error', onError)
        socket.removeListener('close', onClose)
      }
      const finish = (error, data) => {
        if (settled) return
        settled = true
        cleanup()
        error ? reject(error) : resolve(data)
      }
      const onMessage = data => {
        if (isEventPacketUDP(data)) return
        if (!Buffer.isBuffer(data) || data.length < PROTOCOL.ZK_HEADER_LEN) {
          return finish(Object.assign(new Error('UDP reply is shorter than the protocol header'), {
            code: 'INVALID_RESPONSE_LENGTH', responseLength: data?.length || 0,
            expectedResponseLength: PROTOCOL.ZK_HEADER_LEN, operation,
          }))
        }
        finish(null, data)
      }
      const onError = error => finish(Object.assign(error, { code: error.code || 'SOCKET_ERROR', operation }))
      const onClose = () => finish(Object.assign(new Error('UDP socket closed while waiting for a response'), { code: 'SOCKET_DISCONNECTED', operation }))
      const timer = setTimeout(() => finish(Object.assign(new Error(`${operation} timed out waiting for a device response`), {
        code: operation === 'initial data response' ? 'DATA_RESPONSE_TIMEOUT' : (operation === 'protocol handshake' ? 'HANDSHAKE_TIMEOUT' : 'COMMAND_RESPONSE_TIMEOUT'),
        operation, retryable: true,
      })), timeout)
      socket.on('message', onMessage)
      socket.once('error', onError)
      socket.once('close', onClose)
      socket.send(msg, 0, msg.length, this.port, this.ip, error => {
        if (error) finish(Object.assign(new Error(`UDP write failed: ${error.message}`), {
          code: 'SOCKET_WRITE_FAILED', originalCode: error.code, cause: error, operation,
        }))
      })
    })
  }

  /**
  * 
  * @param {*} command 
  * @param {*} data 
  * 
  * 
  * reject error when command fail and resolve data when success
  */
  async executeCmd(command, data = '') {
    // Mirror TCP behavior: reject pre-connect calls. CMD_CONNECT/CMD_AUTH/CMD_EXIT bypass the gate.
    if (![COMMANDS.CMD_CONNECT, COMMANDS.CMD_AUTH, COMMANDS.CMD_EXIT].includes(command) && !this.is_connect) {
      throw new ZKError(Object.assign(new Error('NOT_CONNECTED'), { code: 'NOT_CONNECTED' }), 'executeCmd', this.ip)
    }
    if (command === COMMANDS.CMD_CONNECT) {
      this.sessionId = 0
      this.replyId = 0
    } else {
      this.replyId++
    }
    const buf = createUDPHeader(command, this.sessionId || 0, this.replyId, data)
    const reply = await this.writeMessage(buf, command === COMMANDS.CMD_CONNECT || command === COMMANDS.CMD_EXIT || command === COMMANDS.CMD_AUTH)
    if (command === COMMANDS.CMD_CONNECT) {
      if (reply.length < PROTOCOL.ZK_HEADER_LEN) {
        throw Object.assign(new Error('UDP handshake response is shorter than the protocol header'), {
          code: 'INVALID_RESPONSE_LENGTH', responseLength: reply.length,
          expectedResponseLength: PROTOCOL.ZK_HEADER_LEN,
        })
      }
      this.sessionId = reply.readUInt16LE(4)
    }
    return reply
  }


  sendChunkRequest(start, size) {
    this.replyId++;
    const reqData = Buffer.alloc(8)
    reqData.writeUInt32LE(start, 0)
    reqData.writeUInt32LE(size, 4)
    const buf = createUDPHeader(COMMANDS.CMD_DATA_RDY, this.sessionId, this.replyId, reqData)

    return new Promise((resolve, reject) => {
      if (!this.socket) return reject(Object.assign(new Error('UDP socket is not open'), { code: 'SOCKET_DISCONNECTED' }))
      this.socket.send(buf, 0, buf.length, this.port, this.ip, err => {
        if (err) return reject(Object.assign(new Error(`UDP chunk write failed: ${err.message}`), {
          code: 'SOCKET_WRITE_FAILED', originalCode: err.code, cause: err,
          chunkOffset: start, expectedLength: size,
        }))
        resolve(true)
      })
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
  async readWithBuffer(reqData, cb = null) {
    this.replyId++
    const request = createUDPHeader(COMMANDS.CMD_DATA_WRRQ, this.sessionId, this.replyId, reqData)
    const reply = await this.requestData(request)
    if (!Buffer.isBuffer(reply) || reply.length < PROTOCOL.ZK_HEADER_LEN) {
      throw Object.assign(new Error('Initial UDP data response is truncated'), {
        code: 'INVALID_RESPONSE_LENGTH', responseLength: reply?.length || 0,
        expectedResponseLength: PROTOCOL.ZK_HEADER_LEN,
      })
    }
    const header = decodeUDPHeader(reply)
    if (header.commandId === COMMANDS.CMD_DATA) {
      return { data: reply.subarray(PROTOCOL.ZK_HEADER_LEN), mode: 8, err: null }
    }
    if (![COMMANDS.CMD_ACK_OK, COMMANDS.CMD_PREPARE_DATA].includes(header.commandId)) {
      throw Object.assign(new Error(`Device rejected buffered read with ${exportErrorMessage(header.commandId)}`), {
        code: header.commandId === COMMANDS.CMD_ACK_ERROR_CMD ? 'UNSUPPORTED_COMMAND' : 'DEVICE_COMMAND_REJECTED',
        requestCommandId: COMMANDS.CMD_DATA_WRRQ, responseCommandId: header.commandId,
      })
    }

    const prepare = reply.subarray(PROTOCOL.ZK_HEADER_LEN)
    if (prepare.length < 5) throw Object.assign(new Error('UDP data preparation response is missing its size field'), {
      code: 'INVALID_RESPONSE_LENGTH', responseLength: prepare.length, expectedResponseLength: 5,
    })
    const size = prepare.readUIntLE(1, 4)
    const MAX_TRANSFER_SIZE = 128 * 1024 * 1024
    if (size > MAX_TRANSFER_SIZE) throw Object.assign(new Error(`Device announced an unsupported transfer size (${size} bytes)`), {
      code: 'PACKET_TOO_LARGE', announcedLength: size, maxLength: MAX_TRANSFER_SIZE,
    })
    if (size === 0) return { data: Buffer.alloc(4), mode: 8, err: null }

    const timeout = this.timeout || TIMEOUTS.CHUNK_UDP
    const totalBuffer = Buffer.allocUnsafe(size)
    let received = 0
    return new Promise(resolve => {
      let settled = false
      let completionAck = false
      const cleanup = () => {
        clearTimeout(timer)
        this.socket?.removeListener('message', handleMessage)
        this.socket?.removeListener('close', handleClose)
      }
      const finish = err => {
        if (settled) return
        settled = true
        cleanup()
        resolve({ data: totalBuffer.subarray(0, received), mode: 8, err: err || null })
      }
      let timer = setTimeout(() => finish(Object.assign(new Error(`UDP data transfer timed out after ${received} of ${size} bytes`), {
        code: 'DATA_TRANSFER_TIMEOUT', receivedLength: received, expectedLength: size, retryable: true,
      })), timeout)
      const handleClose = () => finish(Object.assign(new Error('UDP socket disconnected during data transfer'), { code: 'SOCKET_DISCONNECTED' }))
      const handleMessage = packet => {
        if (isEventPacketUDP(packet)) return
        if (!Buffer.isBuffer(packet) || packet.length < PROTOCOL.ZK_HEADER_LEN) {
          return finish(Object.assign(new Error('UDP chunk response is shorter than its header'), {
            code: 'INVALID_RESPONSE_LENGTH', responseLength: packet?.length || 0,
            expectedResponseLength: PROTOCOL.ZK_HEADER_LEN,
          }))
        }
        const chunkHeader = decodeUDPHeader(packet)
        if (chunkHeader.commandId === COMMANDS.CMD_PREPARE_DATA) return
        if (chunkHeader.commandId === COMMANDS.CMD_ACK_OK) {
          completionAck = true
          if (received === size) finish(null)
          return
        }
        if (chunkHeader.commandId !== COMMANDS.CMD_DATA) {
          return finish(Object.assign(new Error(`Unexpected UDP chunk response ${exportErrorMessage(chunkHeader.commandId)}`), {
            code: chunkHeader.commandId === COMMANDS.CMD_ACK_ERROR_CMD ? 'UNSUPPORTED_COMMAND' : 'DEVICE_COMMAND_REJECTED',
            responseCommandId: chunkHeader.commandId,
          }))
        }
        const chunk = packet.subarray(PROTOCOL.ZK_HEADER_LEN)
        if (!chunk.length || received + chunk.length > size) {
          return finish(Object.assign(new Error('UDP chunk length does not match the announced data size'), {
            code: 'INCOMPLETE_DATA_TRANSFER', receivedLength: received,
            receivedChunkLength: chunk.length, expectedLength: size,
          }))
        }
        chunk.copy(totalBuffer, received)
        received += chunk.length
        if (received === size && completionAck) return finish(null)
        clearTimeout(timer)
        timer = setTimeout(() => finish(Object.assign(new Error(`UDP data transfer timed out after ${received} of ${size} bytes`), {
          code: 'DATA_TRANSFER_TIMEOUT', receivedLength: received, expectedLength: size, retryable: true,
        })), timeout)
        try { cb && cb(received, size) } catch (error) {
          log(`[UDP][PROGRESS_CALLBACK] ${error?.message || error}`)
        }
      }

      this.socket.on('message', handleMessage)
      this.socket.once('close', handleClose)
      const requests = []
      for (let offset = 0; offset < size; offset += MAX_CHUNK) {
        requests.push(this.sendChunkRequest(offset, Math.min(MAX_CHUNK, size - offset)))
      }
      Promise.all(requests).catch(finish)
    })
  }


  async getUsers() {

    // Free Buffer Data to request Data
    if (this.socket) {
      try {
        await this.freeData()
      } catch (err) {
        return Promise.reject(err)
      }
    }


    let data = null
    try {
      data = await this.readWithBuffer(REQUEST_DATA.GET_USERS)
    } catch (err) {
      return Promise.reject(err)
    }

    // Free Buffer Data after requesting data
    if (this.socket) {
      try {
        await this.freeData()
      } catch (err) {
        return Promise.reject(err)
      }
    }

    // UDP firmwares use compact 28-byte user records (no password/cardno).
    const recordSize = PACKET_SIZES.USER_UDP
    if (!Buffer.isBuffer(data.data) || data.data.length < 4) {
      return { data: [], err: data.err || Object.assign(new Error('User data response is shorter than its count header'), { code: 'INVALID_RESPONSE_LENGTH', responseLength: data.data?.length || 0, expectedResponseLength: 4 }) }
    }
    let userData = data.data.subarray(4)
    const users = []

    while (userData.length >= recordSize) {
      users.push(decodeUserData28(userData.subarray(0, recordSize)))
      userData = userData.subarray(recordSize)
    }

    const err = data.err || (userData.length ? Object.assign(new Error(`User data has ${userData.length} trailing bytes; record size is ${recordSize}`), { code: 'INCOMPLETE_DATA_TRANSFER', trailingBytes: userData.length, recordSize }) : null)
    return { data: users, err }

  }


  /**
   * 
   * @param {*} ip 
   * @param {*} callbackInProcess  
   *  reject error when starting request data
   *  return { data: records, err: Error } when receiving requested data
   */


  async getAttendances(callbackInProcess = () => { }) {
    if (this.socket) {
      try {
        await this.freeData()
      } catch (err) {
        return Promise.reject(err)
      }
    }

    let data = null
    try{
      data = await this.readWithBuffer(REQUEST_DATA.GET_ATTENDANCE_LOGS, callbackInProcess)
    }catch(err){
      return Promise.reject(err)
    }
    
    if (this.socket) {
      try {
        await this.freeData()
      } catch (err) {
        return Promise.reject(err)
      }
    }

    // `data.mode` is set when the device returned a small (CMD_DATA inline) reply
    // — those use half-width 8-byte records. Otherwise the records are 16 bytes.
    const recordSize = data.mode ? PACKET_SIZES.ATT_LOG_UDP_COMPACT : PACKET_SIZES.ATT_LOG_UDP_FULL
    if (!Buffer.isBuffer(data.data) || data.data.length < 4) {
      return { data: [], err: data.err || Object.assign(new Error('Attendance response is shorter than its count header'), { code: 'INVALID_RESPONSE_LENGTH', responseLength: data.data?.length || 0, expectedResponseLength: 4 }) }
    }
    let recordData = data.data.subarray(4)
    const records = []

    while (recordData.length >= recordSize) {
      const record = decodeRecordData16(recordData.subarray(0, recordSize))
      records.push({ ...record, ip: this.ip })
      recordData = recordData.subarray(recordSize)
    }

    const err = data.err || (recordData.length ? Object.assign(new Error(`Attendance data has ${recordData.length} trailing bytes; record size is ${recordSize}`), { code: 'INCOMPLETE_DATA_TRANSFER', trailingBytes: recordData.length, recordSize }) : null)
    return { data: records, err }

  }



  async freeData() {
    return await this.executeCmd(COMMANDS.CMD_FREE_DATA, '')
  }

  async getTime() {
		const time = await this.executeCmd(COMMANDS.CMD_GET_TIME, '')
    const header = decodeUDPHeader(time)
    if (header.commandId !== COMMANDS.CMD_ACK_OK) {
      throw Object.assign(new Error(`Device rejected CMD_GET_TIME with ${exportErrorMessage(header.commandId)}`), {
        code: 'DEVICE_COMMAND_REJECTED', requestCommandId: COMMANDS.CMD_GET_TIME,
        responseCommandId: header.commandId, ip: this.ip, port: this.port, transport: 'udp',
      })
    }
    if (time.length < 12) throw Object.assign(new Error('Device time response is too short'), { code: 'INVALID_RESPONSE_LENGTH', responseLength: time.length, expectedResponseLength: 12 })
		return timeParser.decode(time.readUInt32LE(8))
	}

  async getInfo() {
    const data = await this.executeCmd(COMMANDS.CMD_GET_FREE_SIZES, '')
    if (!Buffer.isBuffer(data) || data.length < PROTOCOL.ZK_HEADER_LEN) {
      throw Object.assign(new Error('Device information response is shorter than the protocol header'), { code: 'INVALID_RESPONSE_LENGTH', responseLength: data?.length || 0, expectedResponseLength: PROTOCOL.ZK_HEADER_LEN })
    }
    const header = decodeUDPHeader(data)
    if (header.commandId !== COMMANDS.CMD_ACK_OK && header.commandId !== COMMANDS.CMD_ACK_DATA) {
      throw Object.assign(new Error(`Device rejected CMD_GET_FREE_SIZES with ${exportErrorMessage(header.commandId)}`), {
        code: header.commandId === COMMANDS.CMD_ACK_ERROR_CMD ? 'UNSUPPORTED_COMMAND' : 'DEVICE_COMMAND_REJECTED',
        requestCommandId: COMMANDS.CMD_GET_FREE_SIZES, responseCommandId: header.commandId,
        ip: this.ip, port: this.port, transport: 'udp',
      })
    }
    const requiredLength = Math.max(FREE_SIZES_OFFSETS.USER_COUNT, FREE_SIZES_OFFSETS.LOG_COUNT, FREE_SIZES_OFFSETS.LOG_CAPACITY) + 4
    if (data.length < requiredLength) {
      throw Object.assign(new Error(`Device information response is ${data.length} bytes; expected at least ${requiredLength}`), {
        code: 'INVALID_RESPONSE_LENGTH', responseLength: data.length, expectedResponseLength: requiredLength,
        requestCommandId: COMMANDS.CMD_GET_FREE_SIZES, responseCommandId: header.commandId,
        ip: this.ip, port: this.port, transport: 'udp',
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
    if (!Buffer.isBuffer(data) || data.length < PROTOCOL.ZK_HEADER_LEN) {
      throw Object.assign(new Error('Firmware response is shorter than the protocol header'), { code: 'INVALID_RESPONSE_LENGTH', responseLength: data?.length || 0, expectedResponseLength: PROTOCOL.ZK_HEADER_LEN })
    }
    const header = decodeUDPHeader(data)
    if (header.commandId !== COMMANDS.CMD_ACK_OK && header.commandId !== COMMANDS.CMD_ACK_DATA) {
      throw Object.assign(new Error(`Device rejected CMD_GET_VERSION with ${exportErrorMessage(header.commandId)}`), {
        code: header.commandId === COMMANDS.CMD_ACK_ERROR_CMD ? 'UNSUPPORTED_COMMAND' : 'DEVICE_COMMAND_REJECTED',
        requestCommandId: COMMANDS.CMD_GET_VERSION, responseCommandId: header.commandId,
        ip: this.ip, port: this.port, transport: 'udp',
      })
    }
    const text = data.subarray(PROTOCOL.ZK_HEADER_LEN).toString('utf8')
      .replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim()
    const versionMatch = text.match(/(?:Ver\s*)?\d+(?:\.\d+)+(?:\s+[A-Za-z].*)?/i)
    if (!versionMatch) throw Object.assign(new Error('Device returned no recognizable firmware version'), {
      code: 'INVALID_FIRMWARE_RESPONSE', requestCommandId: COMMANDS.CMD_GET_VERSION,
      responseCommandId: header.commandId, responseLength: data.length,
      ip: this.ip, port: this.port, transport: 'udp',
    })
    return versionMatch[0].trim()
  }

  async clearAttendanceLog (){
    return await this.executeCmd(COMMANDS.CMD_CLEAR_ATTLOG, '')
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
      // CMD_EXIT errors are non-fatal — we still want to close the socket.
    }
    this.is_connect = false
    return await this.closeSocket()
  }



  async getRealTimeLogs(cb = () => { }) {
    if (!this.socket) throw Object.assign(new Error('UDP socket is not open'), { code: 'SOCKET_DISCONNECTED' })
    this._eventCallbacks.add(cb)
    this.replyId++
    const buf = createUDPHeader(COMMANDS.CMD_REG_EVENT, this.sessionId, this.replyId, REQUEST_DATA.GET_REAL_TIME_EVENT)
    try {
      const reply = await this._sendAndWait(buf, this.timeout || TIMEOUTS.CONNECT, 'protocol handshake')
      const header = decodeUDPHeader(reply)
      if (header.commandId !== COMMANDS.CMD_ACK_OK) {
        throw Object.assign(new Error(`Device rejected event registration with ${exportErrorMessage(header.commandId)}`), {
          code: 'DEVICE_COMMAND_REJECTED', requestCommandId: COMMANDS.CMD_REG_EVENT,
          responseCommandId: header.commandId,
        })
      }
    } catch (error) {
      this._eventCallbacks.delete(cb)
      throw error
    }
  }
}




module.exports = ZKLibUDP
