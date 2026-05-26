// Generic Thing/Tuya SDK localKey hook points for authorized device analysis.
//
// This script avoids app-specific log strings and targets shared SDK classes
// that pass device/group local keys into MQTT, LAN, BLE, and activation flows.
// Run with an explicit native realm on Waydroid Java targets, for example:
//
//   PID=$(adb -s DEVICE shell pidof com.example.app | tr -d '\r')
//   frida -D DEVICE -p "$PID" --realm=native --runtime=qjs \
//     -l scripts/frida/tuya-localkey-generic-hook.js -q -t 40

function asString(value) {
  if (value === null || value === undefined) return null;
  try {
    return value.toString();
  } catch (error) {
    return "<toString failed: " + error + ">";
  }
}

function emit(kind, payload) {
  payload.kind = kind;
  payload.at = Date.now();
  send(payload);
}

function emitKey(source, devId, localKey, extra) {
  localKey = asString(localKey);
  if (!localKey || localKey.length < 6) return;
  const payload = extra || {};
  payload.source = source;
  payload.devId = asString(devId);
  payload.localKey = localKey;
  payload.length = localKey.length;
  emit("localKey", payload);
}

function hookLocalKeyAccessors(className) {
  try {
    const Cls = Java.use(className);
    if (Cls.getLocalKey) {
      Cls.getLocalKey.implementation = function () {
        const value = this.getLocalKey();
        let devId = null;
        try {
          if (this.getDevId) devId = this.getDevId();
        } catch (_) {}
        try {
          if (!devId && this.getId) devId = this.getId();
        } catch (_) {}
        emitKey(className + ".getLocalKey", devId, value, {});
        return value;
      };
      emit("hook-ok", { on: className + ".getLocalKey" });
    }
    if (Cls.setLocalKey) {
      Cls.setLocalKey.overloads.forEach(function (overload) {
        overload.implementation = function (value) {
          let devId = null;
          try {
            if (this.getDevId) devId = this.getDevId();
          } catch (_) {}
          emitKey(className + ".setLocalKey", devId, value, {});
          return overload.apply(this, arguments);
        };
      });
      emit("hook-ok", { on: className + ".setLocalKey" });
    }
  } catch (error) {
    emit("hook-skip", { on: className, err: String(error) });
  }
}

function hookStringLocalKeyMethod(className, methodName, sourceName) {
  try {
    const Cls = Java.use(className);
    Cls[methodName].overload("java.lang.String").implementation = function (topicOrId) {
      const value = this[methodName](topicOrId);
      emitKey(sourceName, topicOrId, value, { topicOrId: asString(topicOrId) });
      return value;
    };
    emit("hook-ok", { on: className + "." + methodName });
  } catch (error) {
    emit("hook-skip", { on: className + "." + methodName, err: String(error) });
  }
}

Java.perform(function () {
  emit("ready", { javaAvailable: Java.available });

  [
    "com.thingclips.smart.interior.device.bean.DeviceRespBean",
    "com.thingclips.smart.sdk.bean.DeviceBean",
    "com.thingclips.smart.sdk.bean.GroupBean",
    "com.thingclips.smart.sdk.bean.BlueMeshBean",
    "com.thingclips.smart.sdk.bean.LocalKeyBean",
    "com.thingclips.sdk.config.bean.LocalDeviceBean",
    "com.thingclips.sdk.ble.core.protocol.entity.ActivatorResultParam",
    "com.thingclips.sdk.ble.core.protocol.entity.SecretKeyUpdateParam",
    "com.thingclips.sdk.ble.core.connect.bean.TargetDeviceBean",
    "com.thingclips.sdk.ble.core.connect.bean.SecretKeyBean",
    "com.tuya.smart.interior.device.bean.DeviceRespBean",
    "com.tuya.smart.sdk.bean.DeviceBean",
    "com.tuya.smart.sdk.bean.GroupBean",
    "com.tuya.smart.sdk.bean.BlueMeshBean",
    "com.tuya.smart.sdk.bean.LocalKeyBean",
  ].forEach(hookLocalKeyAccessors);

  hookStringLocalKeyMethod(
    "com.thingclips.sdk.device.pdpbbpd",
    "getLocalKey",
    "ThingSmartServerManager.getLocalKey",
  );
  hookStringLocalKeyMethod(
    "com.thingclips.sdk.device.dpqqpqq",
    "getLocalKey",
    "MqttFlowRespParseListener.getLocalKey",
  );
  hookStringLocalKeyMethod(
    "com.thingclips.smart.plugin.tunidevicecontrolmanager.MQSingleTransfer",
    "getLocalKey",
    "MQSingleTransfer.getLocalKey",
  );

  try {
    const MsgMgr = Java.use("com.thingclips.sdk.mqtt.qqdqqpd");
    MsgMgr.bdpdqbp.overload("com.thingclips.sdk.mqtt.dqddqdp").implementation = function (listener) {
      emit("mqtt-parse", { source: "ThingMessageManager.bdpdqbp" });
      return this.bdpdqbp(listener);
    };
    emit("hook-ok", { on: "com.thingclips.sdk.mqtt.qqdqqpd.bdpdqbp" });
  } catch (error) {
    emit("hook-skip", { on: "com.thingclips.sdk.mqtt.qqdqqpd.bdpdqbp", err: String(error) });
  }
});
