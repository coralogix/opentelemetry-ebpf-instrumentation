/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package testutil;

import java.util.concurrent.Callable;

/**
 * Classes that are first loaded after the agent is installed. They live outside
 * io.opentelemetry.obi so that Agent.builder() does not ignore them.
 */
public final class WarmUpTargets {
  private WarmUpTargets() {}

  public static final class Plain {}

  public static final class Task implements Runnable {
    @Override
    public void run() {}
  }

  public static final class Job implements Callable<String> {
    @Override
    public String call() {
      return "";
    }
  }
}
