const isRecord = value => value !== null && typeof value === "object" && !Array.isArray(value);
const isText = value => typeof value === "string";
const isNonblank = value => isText(value) && value.trim().length > 0;

export function validateConversationConfig(value) {
  if (!isRecord(value) || !isNonblank(value.name) ||
      !isText(value.persona) || !isText(value.welcome_message) ||
      !Array.isArray(value.capabilities) || !value.capabilities.every(isNonblank)) {
    throw new Error("Configuration response was invalid.");
  }
  return value;
}

export function validateConversationReply(value) {
  if (!isRecord(value) || !isNonblank(value.reply) ||
      !Array.isArray(value.memories_added) ||
      !value.memories_added.every(memory =>
        isRecord(memory) && isNonblank(memory.key) && isText(memory.value))) {
    throw new Error("Conversation response was invalid. Your message is preserved.");
  }
  return value;
}
