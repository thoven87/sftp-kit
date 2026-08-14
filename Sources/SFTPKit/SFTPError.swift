//
//  SFTPError.swift
//  sftp-kit
//

public enum SFTPError: Error, Sendable, CustomStringConvertible {
  case authFailed(String)
  case hostKeyRejected
  case connectionClosed
  case serverError(code: UInt32, message: String)
  case unexpectedResponse
  /// TCP connect, SSH handshake, auth, or SFTP data transfer exceeded the
  /// 60-second overall timeout set in `SFTPClient.withSession`.
  case timedOut

  public var description: String {
    switch self {
    case .authFailed(let m): return "SFTP auth failed: \(m)"
    case .hostKeyRejected: return "SFTP host key rejected — presented key does not match pinned key"
    case .connectionClosed: return "SFTP connection closed unexpectedly"
    case .serverError(let c, let m): return "SFTP server error \(c): \(m)"
    case .unexpectedResponse: return "SFTP unexpected response type"
    case .timedOut: return "SFTP operation timed out (60 s)"
    }
  }
}
