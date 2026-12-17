
/**
 * ZKError — wraps a transport-level Error with the device IP and command name
 * that produced it, so callers can correlate failures across multiple devices.
 *
 * All ZKLib public methods reject with a ZKError, never a raw Error.
 */

const ERROR_TYPES = {
    ECONNRESET: 'ECONNRESET',
    ECONNREFUSED: 'ECONNREFUSED',
    EADDRINUSE: 'EADDRINUSE',
    ETIMEDOUT: 'ETIMEDOUT',
}

class ZKError extends Error {
    /**
     * @param {Error} err     The underlying error.
     * @param {string} command  Logical command name (e.g. "[TCP] getUsers").
     * @param {string} ip       Device IP for correlation.
     */
    constructor(err, command, ip) {
        const cause = err instanceof Error ? err : new Error(String(err ?? 'Unknown device error'))
        super(cause.message, { cause })
        this.name = 'ZKError'
        this.code = cause.code || 'DEVICE_ERROR'
        this.stack = cause.stack || this.stack
        this.err = cause
        this.ip = ip
        this.command = command
        for (const key of [
            'port', 'transport', 'operation', 'requestCommandId', 'requestCommandName',
            'responseCommandId', 'responseCommandName', 'responseLength',
            'expectedResponseLength', 'elapsedMs', 'retryable', 'originalCode',
            'tcpError', 'udpError',
        ]) {
            if (cause[key] !== undefined) this[key] = cause[key]
        }
    }

    /**
     * Human-readable summary suitable for surfacing to end users.
     * @returns {string}
     */
    toast() {
        if (this.err.code === ERROR_TYPES.ECONNRESET) {
            return 'Another device is connecting to the device so the connection is interrupted'
        } else if (this.err.code === ERROR_TYPES.ECONNREFUSED) {
            return 'IP of the device is refused'
        } else {
            return this.err.message
        }
    }

    /**
     * Structured form for logging / serialization.
     * @returns {{ err: { message: string, code: string }, ip: string, command: string }}
     */
    getError() {
        return {
            name: this.name,
            message: this.message,
            code: this.code,
            err: {
                message: this.err.message,
                code: this.err.code,
                name: this.err.name,
                stack: this.err.stack,
                cause: this.err.cause ? {
                    name: this.err.cause.name,
                    message: this.err.cause.message,
                    code: this.err.cause.code,
                } : undefined,
            },
            ip: this.ip,
            command: this.command,
            port: this.port,
            transport: this.transport,
            operation: this.operation,
            requestCommandId: this.requestCommandId,
            requestCommandName: this.requestCommandName,
            responseCommandId: this.responseCommandId,
            responseCommandName: this.responseCommandName,
            responseLength: this.responseLength,
            expectedResponseLength: this.expectedResponseLength,
            elapsedMs: this.elapsedMs,
            retryable: this.retryable,
            originalCode: this.originalCode,
            tcpError: this.tcpError,
            udpError: this.udpError,
        }
    }

    toJSON() {
        return this.getError()
    }
}

module.exports = {
    ZKError,
    ERROR_TYPES,
}
