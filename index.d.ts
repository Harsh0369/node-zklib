declare class ZKLib {
  constructor(
    ip: string,
    port: number,
    timeout: number,
    inport: number,
    options: { chunkSize?: number; transferTimeout?: number; connectionTimeout?: number; logger?: (event: string, details: Record<string, unknown>) => void; debugProtocol?: boolean },
  );
  constructor(
    ip: string,
    port: number,
    timeout: number,
    inport: number,
    comm_code?: number,
    protocol?: "tcp" | "udp" | null,
    options?: { chunkSize?: number; transferTimeout?: number; connectionTimeout?: number; logger?: (event: string, details: Record<string, unknown>) => void; debugProtocol?: boolean },
  );

  /** Connect using the selected transport; automatic mode falls back only when TCP is refused. */
  createSocket(
    onError?: (error: Error) => void,
    onClose?: (transport: "tcp" | "udp") => void,
  ): Promise<void>;
  getUsers(): Promise<{ data: unknown[]; err?: Error | null }>;
  /**
   * Read attendance logs. since is applied locally after the device read and
   * does not reduce the transfer size. Check err before treating data as complete.
   */
  getAttendances(
    callback?: (received: number, total: number) => void,
    options?: { since?: Date | string },
  ): Promise<{
    data: AttendanceRecord[];
    err?: Error | null;
    totalRecords: number;
    deviceFiltered: false;
  }>;
  getAttendances(options?: { since?: Date | string }): Promise<{
    data: AttendanceRecord[];
    err?: Error | null;
    totalRecords: number;
    deviceFiltered: false;
  }>;
  /** Register an event callback; the subscription remains active until disconnect. */
  getRealTimeLogs(callback: (event: { userId: string; attTime: Date }) => void): Promise<void>;
  getTime(): Promise<Date>;
  getInfo(): Promise<{ userCounts: number; logCounts: number; logCapacity: number }>;
  getFirmwareVersion(): Promise<string>;
  getSocketStatus(): Promise<unknown>;
  freeData(): Promise<unknown>;
  /** Delete every attendance record stored on the device. */
  clearAttendanceLog(): Promise<unknown>;
  disableDevice(): Promise<unknown>;
  enableDevice(): Promise<unknown>;
  executeCmd(command: number, data?: Buffer | string): Promise<Buffer>;
  disconnect(): Promise<boolean>;
  setIntervalSchedule(callback: () => void, timer: number): void;
  setTimerSchedule(callback: () => void, timer: number): void;
}

/** Attendance record decoded from a device response. */
interface AttendanceRecord {
  userSn?: number;
  deviceUserId: string | number;
  recordTime: Date;
  ip?: string;
}

export = ZKLib;
