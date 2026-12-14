/*
 * Copyright The OpenTelemetry Authors
 * SPDX-License-Identifier: Apache-2.0
 */

package io.opentelemetry.obi.java;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.security.ProtectionDomain;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import net.bytebuddy.agent.ByteBuddyAgent;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.agent.builder.ResettableClassFileTransformer;
import org.junit.jupiter.api.Test;

/**
 * Regression test for the attach deadlock in issue #4244: no Byte Buddy class may be loaded for the
 * first time once the agent's transformer is registered. Otherwise a thread holding the loading
 * lock of a JDK class that Byte Buddy needs (for example java.util.LinkedList) can deadlock with
 * the installing thread.
 *
 * <p>Runs in a fresh JVM, because other tests in this JVM may already have loaded the classes.
 */
class AgentWarmUpTest {
  private static final String BYTE_BUDDY_PREFIX = "net/bytebuddy/";

  // Classes that cannot take part in the deadlock even when loaded after registration.
  private static final Set<String> HARMLESS =
      new HashSet<>(
          Arrays.asList(
              // Used only by the installing thread's retransformation pass, never by the
              // transformer.
              "net/bytebuddy/agent/builder/AgentBuilder$RedefinitionStrategy$Collector$PrependableIterator",
              // Empty synthetic constructor-access tag: linking it loads no other class.
              "net/bytebuddy/description/type/TypeList$1"));

  private static final String[] TARGETS = {
    "testutil.WarmUpTargets$Plain", "testutil.WarmUpTargets$Task", "testutil.WarmUpTargets$Job",
  };

  @Test
  void noByteBuddyClassLoadedAfterRegistration() throws Exception {
    String java =
        System.getProperty("java.home") + File.separator + "bin" + File.separator + "java";
    Process process =
        new ProcessBuilder(
                java, "-cp", System.getProperty("java.class.path"), AgentWarmUpTest.class.getName())
            .redirectErrorStream(true)
            .start();

    String output = readAll(process.getInputStream());
    assertTrue(process.waitFor(2, TimeUnit.MINUTES), "child JVM timed out:\n" + output);
    assertEquals(0, process.exitValue(), "child JVM failed:\n" + output);
  }

  public static void main(String[] args) throws Exception {
    Instrumentation inst = ByteBuddyAgent.install();
    AtomicBoolean registered = new AtomicBoolean();
    Set<String> loadedAfterRegistration = new ConcurrentSkipListSet<>();
    ClassFileTransformer recorder =
        new ClassFileTransformer() {
          @Override
          public byte[] transform(
              ClassLoader loader,
              String className,
              Class<?> classBeingRedefined,
              ProtectionDomain protectionDomain,
              byte[] classfileBuffer) {
            if (registered.get()
                && classBeingRedefined == null
                && className != null
                && className.startsWith(BYTE_BUDDY_PREFIX)
                && !HARMLESS.contains(className)) {
              loadedAfterRegistration.add(className);
            }
            return null;
          }
        };
    inst.addTransformer(recorder);

    // Byte Buddy registers the transformer right after the warm-up, or right after
    // onBeforeInstall when there is no warm-up.
    AgentBuilder.InstallationListener registration =
        new AgentBuilder.InstallationListener.Adapter() {
          @Override
          public void onBeforeInstall(
              Instrumentation instrumentation, ResettableClassFileTransformer transformer) {
            registered.set(true);
          }

          @Override
          public void onBeforeWarmUp(
              Set<Class<?>> types, ResettableClassFileTransformer transformer) {
            registered.set(false);
          }

          @Override
          public void onAfterWarmUp(
              Map<Class<?>, byte[]> types,
              ResettableClassFileTransformer transformer,
              boolean transformed) {
            registered.set(true);
          }
        };

    Agent.instrumentations(
            Agent.builder(Collections.emptyMap(), inst).with(registration), Collections.emptyMap())
        .installOn(inst);
    for (String target : TARGETS) {
      Class.forName(target);
    }

    if (!loadedAfterRegistration.isEmpty()) {
      System.out.println("Byte Buddy classes first loaded after the transformer was registered:");
      for (String name : loadedAfterRegistration) {
        System.out.println("  " + name);
      }
      System.exit(1);
    }
  }

  private static String readAll(InputStream in) throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buffer = new byte[8192];
    int n;
    while ((n = in.read(buffer)) != -1) {
      out.write(buffer, 0, n);
    }
    return new String(out.toByteArray(), StandardCharsets.UTF_8);
  }
}
