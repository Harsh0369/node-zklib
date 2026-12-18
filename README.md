# ZKTeco Attendance Client

A Node.js client for ZKTeco biometric attendance terminals. It communicates
with ZK protocol-compatible devices over TCP or UDP and includes buffered
large-read handling, configurable TCP transfer settings, and structured errors.

Maintained by [Harsh0369](https://github.com/Harsh0369). This package is based
on the open-source [node-zklib](https://github.com/caobo171/node-zklib) project.

Device models and firmware vary. A device carrying the ZKTeco name is not
automatically guaranteed to support every command or record format described
here. Confirm compatibility against the exact model and firmware you deploy.

## Install

~~~sh
npm install zkteco-attendance-client
~~~

The package includes TypeScript declarations and can also be used from
CommonJS JavaScript.

## Quick start

~~~js
const ZKLib = require('zkteco-attendance-client')

async function main() {
  const device = new ZKLib(
    '192.168.1.201', // device IP
    4370,            // device port
    45000,           // response/chunk inactivity timeout in milliseconds
    4000,            // local UDP bind port
    { chunkSize: 8192 },
  )

  try {
    await device.createSocket()

    const info = await device.getInfo()
    console.log('Device:', info)

    const result = await device.getAttendances((received, total) => {
      console.log('Read ' + received + ' of ' + total + ' bytes')
    })

    // A timeout or malformed response may include partial records.
    // Treat the read as complete only when err is null.
    if (result.err) throw result.err

    console.log('Received ' + result.data.length + ' attendance records')
  } catch (error) {
    if (typeof error?.getError === 'function') {
      console.error(error.getError())
    } else {
      console.error(error)
    }
  } finally {
    await device.disconnect()
  }
}

main()
~~~

The device must be reachable from the host running Node.js. The default device
port is **4370**; use the port configured on your terminal if it differs.

## Constructor

~~~js
// With a device Comm Key:
new ZKLib(ip, port, timeout, udpInPort, commCode, protocol, options)

// Without a Comm Key:
new ZKLib(ip, port, timeout, udpInPort, options)
~~~

| Argument | Default | Purpose |
| --- | --- | --- |
| ip | — | Device IP address. |
| port | 4370 | Device TCP/UDP port. |
| timeout | 10000 ms | Maximum wait for device responses. On TCP buffered reads it applies per chunk, subject to transferTimeout; on UDP buffered reads it is the overall read timeout. |
| udpInPort | — | Local port used by UDP. It must be available on the host. |
| commCode | 0 | Numeric device Comm Key. Leave at 0 when Comm Key authentication is disabled. |
| protocol | automatic | 'tcp', 'udp', or null/omitted for automatic selection. |
| options | {} | TCP read, connection, and diagnostic settings described below. |

When protocol selection is automatic, the client tries TCP and falls back to
UDP only when the TCP connection is refused. Errors such as a timeout or an
occupied UDP local port are reported as failures; they are not treated as a
successful connection. Set protocol to 'tcp' or 'udp' to use one transport
explicitly.

### Options

| Option | Default | Purpose |
| --- | --- | --- |
| chunkSize | 8192 bytes | TCP data requested per chunk. Accepted values are 512–65472. Smaller chunks create more requests; larger chunks reduce request count but may not suit every device or network. |
| transferTimeout | 900000 ms | Maximum total time for a TCP buffered read. This caps the whole transfer and is separate from the per-response timeout. |
| connectionTimeout | 2000 ms | TCP socket connection timeout. |
| logger | disabled | Receives structured diagnostic events as logger(event, details). |
| debugProtocol | false | Adds protocol-header diagnostics. Attendance and biometric payload contents are not logged by this option. |

These options are passed to the TCP transport. The positional timeout
argument controls response waits on both transports, with the buffered-read
behavior described above. transferTimeout does not add device-side paging or
date filtering.

## Attendance reads and date filtering

getAttendances() reads the device's attendance data, requesting TCP data in
chunks where the device supports buffered reads. It accepts a progress callback
and an optional since filter:

~~~js
const result = await device.getAttendances(
  (received, total) => console.log(received + '/' + total + ' bytes'),
  { since: '2026-01-01T00:00:00Z' },
)

console.log('Records decoded before filtering:', result.totalRecords)
console.log('Records returned:', result.data.length)
console.log('Filtered on device:', result.deviceFiltered) // false
~~~

Some older ESSL/ZKTeco-compatible firmware sends a `CMD_PREPARE_DATA`
acknowledgement before returning each requested `CMD_DATA` chunk. The TCP
transport treats that marker as intermediate and continues waiting for the
actual chunk while retaining transfer timeout and completeness checks.

since is a **local filter** applied after the device read. It keeps records
whose recordTime is at or after the supplied Date or date string; it does not
reduce the amount transferred or avoid a transfer timeout. The standard
attendance command used here has no verified device-side date-range request,
so the client does not send speculative commands. totalRecords is the number
of records decoded before this local filter. If err is set, the read may be
incomplete and totalRecords may describe only records received so far. When
err is set, data is returned without applying since. An invalid since value
throws a TypeError.

## API

| Method | Result | Notes |
| --- | --- | --- |
| `createSocket(onError?, onClose?)` | `Promise<void>` | Opens the selected transport. Auto mode tries TCP, then falls back to UDP only on TCP refusal. |
| `getInfo()` | `Promise<{ userCounts, logCounts, logCapacity }>` | Reads device counters. |
| `getFirmwareVersion()` | `Promise<string>` | Reads and validates the firmware version response. |
| `getUsers()` | `Promise<{ data, err }>` | User record shape can vary by transport and firmware. |
| `getAttendances(onProgress?, options?)` | `Promise<{ data, err, totalRecords, deviceFiltered }>` | Reads logs; optional since filtering happens locally after the read. |
| `getRealTimeLogs(onEvent)` | `Promise<void>` | Registers a callback for real-time events. The subscription remains active until disconnect. |
| `getTime()` | `Promise<Date>` | Reads the device's local time. |
| `getSocketStatus()` | `Promise<unknown>` | Returns the transport status response. |
| `clearAttendanceLog()` | `Promise<unknown>` | **Deletes all attendance records stored on the device.** It does not only delete records already pulled by this client. |
| `disableDevice()` / `enableDevice()` | `Promise<unknown>` | Disables or enables device operation. |
| `freeData()` | `Promise<unknown>` | Releases the device's transfer buffer; normal read methods call it as needed. |
| `executeCmd(command, data?)` | `Promise<Buffer>` | Sends a protocol command directly. |
| `disconnect()` | `Promise<boolean>` | Closes the active connection. Safe to call when already disconnected. |
| `setIntervalSchedule(callback, milliseconds)` / `setTimerSchedule(callback, milliseconds)` | `void` | Convenience scheduling helpers. |

## Returned records

Attendance records have this shape:

~~~js
{ userSn, deviceUserId, recordTime, ip }
~~~

recordTime is a JavaScript Date. userSn may be absent on some UDP firmware
variants.

TCP user records can include uid, role, password, name, cardno, and userId.
Older UDP formats may include only uid, role, name, and userId. Handle user
data as sensitive, especially fields such as password and card numbers.

Real-time events are delivered as:

~~~js
{ userId: string, attTime: Date }
~~~

## Errors and diagnostics

Rejected operations use ZKError, an Error with useful properties such as code,
ip, command, and transport details when available:

~~~js
try {
  await device.getInfo()
} catch (error) {
  console.error(error.code, error.ip, error.command)
  console.error(error.getError()) // structured, JSON-safe details
  console.error(error.toast())    // short human-readable message
}
~~~

Attendance reads can also resolve with an err field and partial data when the
device transfer is incomplete. Check that field before treating a read as
complete.

Common error codes include ECONNREFUSED, ECONNRESET, ETIMEDOUT,
CONNECTION_TIMEOUT, DATA_TRANSFER_TIMEOUT, INCOMPLETE_DATA_TRANSFER, and
INVALID_RESPONSE_LENGTH.

## Protocol commands

For commands without a convenience method, import constants from the package:

~~~js
const ZKLib = require('zkteco-attendance-client')
const { COMMANDS } = require('zkteco-attendance-client/constants')

const device = new ZKLib('192.168.1.201', 4370, 10000, 4000, {})
await device.createSocket()
await device.executeCmd(COMMANDS.CMD_UNLOCK, '')
~~~

Use direct commands only when you know the target firmware supports them. A
third-party protocol reference is available at
<https://github.com/adrobinoga/zk-protocol/blob/master/protocol.md>.

## Development

Run the hardware-free protocol regression suite with:

~~~sh
npm run test:unit
~~~

The tests cover packet framing, response validation, timeout handling, and a
large mocked TCP transfer. They do not replace testing with the exact device
model and firmware you plan to deploy.

## License

ISC
