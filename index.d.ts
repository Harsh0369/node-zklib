declare class ZKLib {
  constructor(
    ip: string,
    port: number,
    timeout: number,
    inport: number,
    options: { chunkSize?: number },
  );
  constructor(
    ip: string,
    port: number,
    timeout: number,
    inport: number,
    comm_code?: number,
    protocol?: "tcp" | "udp" | null,
    options?: { chunkSize?: number },
  );

  createSocket(
    onError?: (error: Error) => void,
    onClose?: (transport: "tcp" | "udp") => void,
  ): Promise<void>;
  getUsers(): Promise<{ data: unknown[]; err?: Error | null }>;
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
  getRealTimeLogs(callback: (event: { userId: string; attTime: Date }) => void): Promise<void>;
  getTime(): Promise<Date>;
  getInfo(): Promise<{ userCounts: number; logCounts: number; logCapacity: number }>;
  getSocketStatus(): Promise<unknown>;
  freeData(): Promise<unknown>;
  clearAttendanceLog(): Promise<unknown>;
  disableDevice(): Promise<unknown>;
  enableDevice(): Promise<unknown>;
  executeCmd(command: number, data?: Buffer | string): Promise<Buffer>;
  disconnect(): Promise<boolean>;
  setIntervalSchedule(callback: () => void, timer: number): void;
  setTimerSchedule(callback: () => void, timer: number): void;
}

interface AttendanceRecord {
  userSn?: number;
  deviceUserId: string | number;
  recordTime: Date;
  ip?: string;
}

export = ZKLib;
