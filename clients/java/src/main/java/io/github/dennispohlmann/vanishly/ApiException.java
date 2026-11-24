package io.github.dennispohlmann.vanishly;

import java.util.Map;

/** An answer other than 2xx: status, error code, message and the whole body. */
public class ApiException extends Exception {
  public final int status;
  public final String error;
  public final Map<String, Object> body;

  public ApiException(int status, String error, String message, Map<String, Object> body) {
    super(status + " " + error + ": " + message);
    this.status = status;
    this.error = error;
    this.body = body;
  }
}
