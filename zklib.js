/**
 * Public client for ZK protocol-compatible attendance terminals.
 *
 * Owns one ZKLibTCP and one ZKLibUDP transport. Every public method delegates
 * through functionWrapper(), which dispatches based on connectionType
 * ('tcp' | 'udp') and wraps thrown errors as ZKError instances.
 *
 * Automatic transport selection tries TCP first and falls back to UDP only
 * when the TCP connection is refused. A UDP bind or handshake failure is
 * reported as a connection failure.
 */
const ZKLibTCP = require('./zklibtcp')
const ZKLibUDP = require('./zklibudp')

const { ZKError, ERROR_TYPES } = require('./zkerror')

class ZKLib {
    /**
     * @param {string} ip Device IP address.
     * @param {number} port Device TCP/UDP port (typically 4370).
     * @param {number} timeout Maximum wait for an expected response, in milliseconds.
     * @param {number} inport Local UDP bind port; used only for UDP.
     * @param {number|object} [comm_code=0] Numeric device Comm Key, or options when no key is used.
     * @param {'tcp'|'udp'|null} [protocol=null] Transport selection; null tries TCP, then UDP only on connection refusal.
     * @param {{chunkSize?: number, transferTimeout?: number, connectionTimeout?: number, logger?: (event: string, details: object) => void, debugProtocol?: boolean}} [options]
     *   TCP chunking, total transfer timeout, connection timeout, and diagnostics.
     */
    constructor(ip, port, timeout, inport, comm_code = 0, protocol = null, options = {}) {
        // Also accept options as the fifth argument for callers that do not use
        // a device communication code: new ZKLib(ip, port, timeout, inport, { chunkSize }).
        if (comm_code && typeof comm_code === 'object') {
            options = comm_code
            comm_code = 0
            protocol = null
        }

        // Preserve the caller's transport choice separately from the active transport.
        this.requestedProtocol = protocol === 'tcp' || protocol === 'udp' ? protocol : null
        this.connectionType = null

        this.zklibTcp = new ZKLibTCP(ip, port, timeout, comm_code, undefined, options)
        this.zklibUdp = new ZKLibUDP(ip, port, timeout, inport, comm_code)
        this.interval = null
        this.timer = null
        this.isBusy = false
        this.ip = ip
        this.comm_code = comm_code || undefined
    }

    async functionWrapper (tcpCallback, udpCallback , command ){
        switch(this.connectionType){
            case 'tcp':
                if(this.zklibTcp.socket){
                    try{
                        const res =  await tcpCallback()
                        return res
                    }catch(err){
                        return Promise.reject(new ZKError(
                            err,
                            `[TCP] ${command}`,
                            this.ip
                        ))
                    }
                }else{
                    return Promise.reject(new ZKError(
                        new Error( `Socket isn't connected !`),
                        `[TCP]`,
                        this.ip
                    ))
                }
            case 'udp':
                if(this.zklibUdp.socket){
                    try{
                        const res =  await udpCallback()
                        return res
                    }catch(err){
                        return Promise.reject(new ZKError(
                            err,
                            `[UDP] ${command}`,
                            this.ip
                        ))
                    }    
                }else{
                    return Promise.reject(new ZKError(
                        new Error( `Socket isn't connected !`),
                        `[UDP]`,
                        this.ip
                    ))
                }
            default:
                return Promise.reject(new ZKError(
                    new Error("Socket isn't connected — call createSocket() first"),
                    command || 'functionWrapper',
                    this.ip
                ))
        }
    }

    /**
     * Open the device connection. Tries TCP first, falls back to UDP on ECONNREFUSED.
     * @param {(err: Error) => void} [cbErr]   Optional socket-error callback.
     * @param {(transport: 'tcp' | 'udp') => void} [cbClose] Optional close callback.
     * @returns {Promise<void>} Rejects with ZKError if neither transport connects.
     */
    async createSocket(cbErr, cbClose){
        const connectUdp = async () => {
            try {
                if (!this.zklibUdp.socket) await this.zklibUdp.createSocket(cbErr, cbClose)
                if (!this.zklibUdp.is_connect) await this.zklibUdp.connect()
                this.connectionType = 'udp'
            } catch (err) {
                this.connectionType = null
                try { await this.zklibUdp.disconnect() } catch (_) {}
                throw err
            }
        }

        if (this.requestedProtocol === 'udp') {
            try { return await connectUdp() } catch (err) {
                throw new ZKError(err, 'UDP CONNECT', this.ip)
            }
        }

        let tcpError = null
        try {
            if (!this.zklibTcp.socket) await this.zklibTcp.createSocket(cbErr, cbClose)
            if (!this.zklibTcp.is_connect) await this.zklibTcp.connect()
            this.connectionType = 'tcp'
            return
        } catch (err) {
            tcpError = err
            this.connectionType = null
            try { await this.zklibTcp.disconnect() } catch (_) {}
        }

        // Some devices answer the TCP handshake with 6001 while their UDP
        // transport still accepts the standard protocol. Probe UDP in auto mode.
        const tryUdp = tcpError.code === ERROR_TYPES.ECONNREFUSED || tcpError.responseCommandId === 6001
        if (this.requestedProtocol === 'tcp' || !tryUdp) {
            throw new ZKError(tcpError, 'TCP CONNECT', this.ip)
        }

        try {
            await connectUdp()
        } catch (udpErr) {
            const fallbackError = Object.assign(new Error(`TCP connection was refused and UDP fallback failed: ${udpErr.message}`), {
                code: udpErr.code || 'UDP_FALLBACK_FAILED',
                cause: udpErr,
                tcpError: { code: tcpError.code, message: tcpError.message },
                udpError: { code: udpErr.code, message: udpErr.message },
                transport: 'udp',
            })
            throw new ZKError(fallbackError, 'UDP CONNECT', this.ip)
        }
    }

    /**
     * @returns {Promise<{ data: object[], err: Error|null }>}
     *   `data` is an array of users; shape differs by transport (see README).
     */
    async getUsers(){
        return await this.functionWrapper(
            ()=> this.zklibTcp.getUsers(),
            ()=> this.zklibUdp.getUsers()
        )
    }

    /**
     * Read attendance records and optionally filter them by their record time.
     * The since filter is local: the device read completes before filtering.
     * Incomplete transfers return their decoded records with err set; callers
     * must check err before treating the data as complete.
     *
     * @param {(received: number, total: number) => void} [cb] Byte progress callback.
     * @param {{since?: Date|string}} [options] Keep records at or after this time.
     * @returns {Promise<{data: object[], err: Error|null, totalRecords: number, deviceFiltered: false}>}
     */
    async getAttendances(cb, options = {}){
        if (cb && typeof cb === 'object') {
            options = cb
            cb = undefined
        }
        const since = options?.since == null ? null : new Date(options.since)
        if (since && !Number.isFinite(since.getTime())) {
            throw new TypeError('Invalid attendance since date')
        }

        const result = await this.functionWrapper(
            ()=> this.zklibTcp.getAttendances(cb),
            ()=> this.zklibUdp.getAttendances(cb),
        )
        const totalRecords = result.data.length
        if (!since || result.err) {
            return { ...result, totalRecords, deviceFiltered: false }
        }

        return {
            ...result,
            data: result.data.filter(record => record.recordTime instanceof Date && record.recordTime >= since),
            totalRecords,
            deviceFiltered: false,
        }
    }

    /**
     * Subscribe to real-time attendance events. Resolves immediately after
     * registering; events arrive via the callback until disconnect().
     * @param {(event: { userId: string, attTime: Date }) => void} cb
     */
    async getRealTimeLogs(cb){
        return await this.functionWrapper(
            ()=> this.zklibTcp.getRealTimeLogs(cb),
            ()=> this.zklibUdp.getRealTimeLogs(cb)
        )
    }

    /**
     * Send CMD_EXIT and close the socket. Safe to call when already disconnected.
     * @returns {Promise<boolean>}
     */
    async disconnect(){
        return await this.functionWrapper(
            ()=> this.zklibTcp.disconnect(),
            ()=> this.zklibUdp.disconnect()
        )
    }

    /**
     * Tell the device to release its internal data buffer. Called automatically
     * before and after getUsers/getAttendances; rarely needed directly.
     */
    async freeData(){
        return await this. functionWrapper(
            ()=> this.zklibTcp.freeData(),
            ()=> this.zklibUdp.freeData()
        )
    }
    
    /** @returns {Promise<Date>} The device's current local time. */
	async getTime() {
		return await this.functionWrapper(
			() => this.zklibTcp.getTime(),
			() => this.zklibUdp.getTime()
		);
	}

    /** Put the device into a disabled state (no keyboard, no fingerprint). */
    async disableDevice(){
        return await this. functionWrapper(
            ()=>this.zklibTcp.disableDevice(),
            ()=>this.zklibUdp.disableDevice()
        )
    }


    /** Re-enable the device after disableDevice(). */
    async enableDevice(){
        return await this.functionWrapper(
            ()=>this.zklibTcp.enableDevice(),
            ()=> this.zklibUdp.enableDevice()
        )
    }


    /**
     * @returns {Promise<{ userCounts: number, logCounts: number, logCapacity: number }>}
     */
    async getInfo(){
        return await this.functionWrapper(
            ()=> this.zklibTcp.getInfo(),
            ()=>this.zklibUdp.getInfo()
        )
    }

    /**
     * Return the cleaned firmware version string reported by the device.
     */
    async getFirmwareVersion(){
        return await this.functionWrapper(
            ()=> this.zklibTcp.getFirmwareVersion(),
            ()=> this.zklibUdp.getFirmwareVersion()
        )
    }


    async getSocketStatus(){
        return await this.functionWrapper(
            ()=>this.zklibTcp.getSocketStatus(),
            ()=> this.zklibUdp.getSocketStatus()
        )
    }

    /**
     * Delete all attendance records on the device. Irreversible.
     * Recommended when the device approaches `logCapacity`; large logs slow it down.
     */
    async clearAttendanceLog(){
        return await this.functionWrapper(
            ()=> this.zklibTcp.clearAttendanceLog(),
            ()=> this.zklibUdp.clearAttendanceLog()
        )
    }

    /**
     * Send an arbitrary ZK protocol command. Use this for opcodes not covered
     * by a first-class method. Opcode reference:
     * https://github.com/adrobinoga/zk-protocol/blob/master/protocol.md
     * @param {number} command  Numeric opcode (see COMMANDS in constants.js).
     * @param {Buffer|string} [data] Optional payload.
     */
    async executeCmd(command, data=''){
        return await this.functionWrapper(
            ()=> this.zklibTcp.executeCmd(command, data),
            ()=> this.zklibUdp.executeCmd(command , data)
        )
    }

    setIntervalSchedule(cb , timer){
        this.interval = setInterval(cb, timer)
    }


    setTimerSchedule(cb, timer){
        this.timer = setTimeout(cb,timer)
    }

    

}


module.exports = ZKLib
