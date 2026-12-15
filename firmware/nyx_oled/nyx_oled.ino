#include <U8g2lib.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <avr/pgmspace.h>

U8G2_SSD1306_128X64_NONAME_1_HW_I2C display(U8G2_R0, U8X8_PIN_NONE);

const uint8_t LINE_BUFFER_SIZE = 96;
const uint8_t SUMMARY_SIZE = 19;
const uint8_t MAX_INTERFACE_OPTIONS = 16;
const uint8_t INTERFACE_NAME_SIZE = 13;
const uint8_t INTERFACE_VISIBLE_ROWS = 4;
const uint32_t HEARTBEAT_TIMEOUT_MS = 5000;
const uint32_t SCREEN_ROTATION_MS = 3000;
const uint32_t DISPLAY_FRAME_INTERVAL_MS = 33;
const uint32_t GREETING_STAGE_MS = 1500;
const uint8_t GREETING_LINE_SIZE = 24;

const char GREETING_LINES[5][2][GREETING_LINE_SIZE] PROGMEM = {
  {"Hiiii!", ""},
  {"Welcome back!", ""},
  {"I'm Nixie, your", "tiny NYX companion!"},
  {"I've been waiting", "for youuuu!"},
  {"Ready to explore?", ""}
};

const char EXPRESSIONS[][9] PROGMEM = {
  "IDLE", "CURIOUS", "FOCUSED", "SLEEPY", "WAKE", "ALERT",
  "HAPPY", "CONFUSED", "EXCITED", "LOVE", "SAD"
};

const char MENU_LABELS[][18] PROGMEM = {
  "LIVE MONITOR", "SELECT INTERFACE", "NETWORK STATUS",
  "ALERT SUMMARY", "SYSTEM INFO"
};

const char MENU_ACTIONS[][18] PROGMEM = {
  "LIVE_MONITOR", "SELECT_INTERFACE", "NETWORK_STATUS",
  "ALERT_SUMMARY", "SYSTEM_INFO"
};

const uint8_t MENU_LENGTH = sizeof(MENU_LABELS) / sizeof(MENU_LABELS[0]);

char lineBuffer[LINE_BUFFER_SIZE];
uint8_t lineLength = 0;
bool discardLine = false;

char expression[9] = "SLEEPY";
char companionState[13] = "IDLE";
char summary[SUMMARY_SIZE] = "WAITING";

uint32_t packetCount = 0;
uint32_t activeFlows = 0;
uint32_t completedFlows = 0;
uint32_t alertCount = 0;
uint32_t lastHeartbeatMs = 0;
uint32_t lastDisplayFrameMs = 0;
uint32_t greetingStartedMs = 0;

bool heartbeatSeen = false;
bool watchdogExpired = false;
bool greetingVisible = true;
bool menuVisible = false;
bool resultVisible = false;
bool interfacePickerVisible = false;
bool interfaceResultVisible = false;

uint8_t selectedMenuItem = 0;
uint8_t interfaceCount = 0;
uint8_t interfaceCursor = 0;
int8_t currentInterfaceIndex = -1;
char interfaceNames[MAX_INTERFACE_OPTIONS][INTERFACE_NAME_SIZE] = {};
char greetingLine[GREETING_LINE_SIZE];

#define DRAW_FLASH(x, y, text) drawFlashString((x), (y), PSTR(text))

void copyFlashString(char *destination, size_t capacity, PGM_P source) {
  if (capacity == 0) return;
  strncpy_P(destination, source, capacity - 1);
  destination[capacity - 1] = '\0';
}

void drawFlashString(int16_t x, int16_t y, PGM_P text) {
  copyFlashString(greetingLine, sizeof(greetingLine), text);
  display.drawStr(x, y, greetingLine);
}

bool isExpression(const char *value) {
  for (uint8_t i = 0; i < sizeof(EXPRESSIONS) / sizeof(EXPRESSIONS[0]); i++) {
    if (strcmp_P(value, EXPRESSIONS[i]) == 0) return true;
  }
  return false;
}

bool isCompanionState(const char *value) {
  return strcmp_P(value, PSTR("CLEAR")) == 0 ||
         strcmp_P(value, PSTR("ANALYSING")) == 0 ||
         strcmp_P(value, PSTR("UNCERTAIN")) == 0 ||
         strcmp_P(value, PSTR("ALERT")) == 0 ||
         strcmp_P(value, PSTR("IDLE")) == 0 ||
         strcmp_P(value, PSTR("DISCONNECTED")) == 0;
}

PGM_P expressionForState(const char *state) {
  if (strcmp_P(state, PSTR("CLEAR")) == 0) return PSTR("HAPPY");
  if (strcmp_P(state, PSTR("ANALYSING")) == 0) return PSTR("FOCUSED");
  if (strcmp_P(state, PSTR("UNCERTAIN")) == 0) return PSTR("CURIOUS");
  if (strcmp_P(state, PSTR("ALERT")) == 0) return PSTR("ALERT");
  if (strcmp_P(state, PSTR("IDLE")) == 0) return PSTR("IDLE");
  return PSTR("SLEEPY");
}

bool parseCount(const char *text, uint32_t *value) {
  if (*text == '\0') return false;

  uint32_t result = 0;

  while (*text != '\0') {
    if (*text < '0' || *text > '9') return false;

    uint8_t digit = static_cast<uint8_t>(*text - '0');

    if (result > (UINT32_MAX - digit) / 10) return false;

    result = result * 10 + digit;
    text++;
  }

  *value = result;
  return true;
}

void copySummary(const char *value) {
  uint8_t outputLength = 0;
  bool previousSpace = true;

  while (*value != '\0' && outputLength < SUMMARY_SIZE - 1) {
    char character = *value++;

    bool valid =
      (character >= 'A' && character <= 'Z') ||
      (character >= '0' && character <= '9') ||
      character == '_' || character == '-';

    if (character == ' ') {
      if (!previousSpace && outputLength < SUMMARY_SIZE - 1) {
        summary[outputLength++] = ' ';
      }
      previousSpace = true;
    } else if (valid) {
      summary[outputLength++] = character;
      previousSpace = false;
    }
  }

  if (outputLength > 0 && summary[outputLength - 1] == ' ') {
    outputLength--;
  }

  summary[outputLength] = '\0';
}

bool parseStatus(char *payload) {
  char *fields[6];
  fields[0] = payload;

  for (uint8_t i = 0; i < 5; i++) {
    char *separator = strchr(fields[i], '|');
    if (separator == NULL) return false;

    *separator = '\0';
    fields[i + 1] = separator + 1;
  }

  if (strchr(fields[5], '|') != NULL || !isCompanionState(fields[0])) {
    return false;
  }

  uint32_t nextPacketCount;
  uint32_t nextActiveFlows;
  uint32_t nextCompletedFlows;
  uint32_t nextAlertCount;

  if (!parseCount(fields[1], &nextPacketCount) ||
      !parseCount(fields[2], &nextActiveFlows) ||
      !parseCount(fields[3], &nextCompletedFlows) ||
      !parseCount(fields[4], &nextAlertCount)) {
    return false;
  }

  bool restoreExpression = watchdogExpired;

  strncpy(companionState, fields[0], sizeof(companionState) - 1);
  companionState[sizeof(companionState) - 1] = '\0';

  packetCount = nextPacketCount;
  activeFlows = nextActiveFlows;
  completedFlows = nextCompletedFlows;
  alertCount = nextAlertCount;

  copySummary(fields[5]);

  heartbeatSeen = true;
  watchdogExpired = false;
  lastHeartbeatMs = millis();

  if (restoreExpression) {
    copyFlashString(expression, sizeof(expression), expressionForState(companionState));
  }

  return true;
}

void emitSelectedMenuAction() {
  Serial.print(F("EVENT:"));
  copyFlashString(greetingLine, sizeof(greetingLine), MENU_ACTIONS[selectedMenuItem]);
  Serial.println(greetingLine);
}

void clearInterfaceOptions() {
  interfaceCount = 0;
  interfaceCursor = 0;
  currentInterfaceIndex = -1;
  for (uint8_t i = 0; i < MAX_INTERFACE_OPTIONS; i++) {
    interfaceNames[i][0] = '\0';
  }
}

bool parseInterfaceOption(char *payload) {
  char *separator = strchr(payload, '|');
  if (separator == NULL) return false;

  *separator = '\0';
  uint32_t index;
  if (!parseCount(payload, &index) || index >= MAX_INTERFACE_OPTIONS) {
    return false;
  }

  const char *name = separator + 1;
  size_t nameLength = strlen(name);
  if (nameLength == 0) return false;

  for (size_t i = 0; i < nameLength; i++) {
    const char character = name[i];
    const bool valid =
      (character >= 'A' && character <= 'Z') ||
      (character >= '0' && character <= '9') ||
      character == ' ' || character == '.' || character == '_' ||
      character == '-';
    if (!valid) return false;
  }

  const size_t copyLength = nameLength < INTERFACE_NAME_SIZE - 1
    ? nameLength
    : INTERFACE_NAME_SIZE - 1;
  memcpy(interfaceNames[index], name, copyLength);
  interfaceNames[index][copyLength] = '\0';
  if (index >= interfaceCount) {
    interfaceCount = static_cast<uint8_t>(index + 1);
  }
  return true;
}

bool parseCurrentInterface(const char *payload) {
  if (strcmp_P(payload, PSTR("NONE")) == 0) {
    currentInterfaceIndex = -1;
    return true;
  }

  uint32_t index;
  if (!parseCount(payload, &index) || index >= interfaceCount) {
    return false;
  }

  currentInterfaceIndex = static_cast<int8_t>(index);
  interfaceCursor = static_cast<uint8_t>(index);
  return true;
}

void openInterfacePicker() {
  selectedMenuItem = 1;
  menuVisible = false;
  resultVisible = false;
  interfaceResultVisible = false;
  interfacePickerVisible = true;
  if (currentInterfaceIndex >= 0 &&
      currentInterfaceIndex < static_cast<int8_t>(interfaceCount)) {
    interfaceCursor = static_cast<uint8_t>(currentInterfaceIndex);
  } else {
    interfaceCursor = 0;
  }
  emitSelectedMenuAction();
}

void moveSelection(int8_t direction) {
  if (interfaceResultVisible) {
    interfaceResultVisible = false;
    interfacePickerVisible = true;
  }

  if (interfacePickerVisible) {
    if (interfaceCount > 0) {
      interfaceCursor = static_cast<uint8_t>(
        (interfaceCursor + interfaceCount + direction) % interfaceCount
      );
    }
    return;
  }

  if (resultVisible) {
    resultVisible = false;
    menuVisible = true;
  }

  if (!menuVisible) {
    menuVisible = true;
  }

  selectedMenuItem = static_cast<uint8_t>(
    (selectedMenuItem + MENU_LENGTH + direction) % MENU_LENGTH
  );
}

void handleSelect() {
  if (interfacePickerVisible) {
    if (interfaceCount == 0) {
      interfacePickerVisible = false;
      interfaceResultVisible = true;
      currentInterfaceIndex = -1;
      return;
    }

    currentInterfaceIndex = static_cast<int8_t>(interfaceCursor);
    interfacePickerVisible = false;
    interfaceResultVisible = true;
    Serial.print(F("EVENT:INTERFACE_SELECTED:"));
    Serial.println(interfaceCursor);
    return;
  }

  if (interfaceResultVisible) {
    interfaceResultVisible = false;
    interfacePickerVisible = true;
    return;
  }

  if (resultVisible) {
    resultVisible = false;
    menuVisible = true;
    return;
  }

  if (!menuVisible) {
    menuVisible = true;
    return;
  }

  if (selectedMenuItem == 1) {
    openInterfacePicker();
    return;
  }

  menuVisible = false;
  resultVisible = true;
  emitSelectedMenuAction();
}

void handleBack() {
  if (interfaceResultVisible) {
    interfaceResultVisible = false;
    interfacePickerVisible = true;
  } else if (interfacePickerVisible || resultVisible) {
    interfacePickerVisible = false;
    resultVisible = false;
    menuVisible = true;
  } else {
    menuVisible = false;
  }
}

void processLine(char *line) {
  for (char *character = line; *character != '\0'; character++) {
    if (*character >= 'a' && *character <= 'z') {
      *character -= ('a' - 'A');
    }
  }

  if (strncmp_P(line, PSTR("EXPR:"), 5) == 0) {
    const char *nextExpression = line + 5;

    if (isExpression(nextExpression)) {
      strncpy(expression, nextExpression, sizeof(expression) - 1);
      expression[sizeof(expression) - 1] = '\0';
    }
    return;
  }

  if (strncmp_P(line, PSTR("STAT:"), 5) == 0) {
    parseStatus(line + 5);
    return;
  }

  if (strcmp_P(line, PSTR("IFACE_CLEAR")) == 0) {
    clearInterfaceOptions();
    return;
  }

  if (strncmp_P(line, PSTR("IFACE_CURRENT:"), 14) == 0) {
    parseCurrentInterface(line + 14);
    return;
  }

  if (strncmp_P(line, PSTR("IFACE:"), 6) == 0) {
    parseInterfaceOption(line + 6);
    return;
  }

  if (greetingVisible) return;

  if (strcmp_P(line, PSTR("UP")) == 0) {
    moveSelection(-1);
  } else if (strcmp_P(line, PSTR("DOWN")) == 0) {
    moveSelection(1);
  } else if (strcmp_P(line, PSTR("SELECT")) == 0) {
    handleSelect();
  } else if (strcmp_P(line, PSTR("BACK")) == 0) {
    handleBack();
  }
}

void readSerialInput() {
  while (Serial.available() > 0) {
    char character = static_cast<char>(Serial.read());

    if (character == '\r') continue;

    if (character == '\n') {
      if (!discardLine) {
        lineBuffer[lineLength] = '\0';
        processLine(lineBuffer);
      }

      lineLength = 0;
      discardLine = false;
      continue;
    }

    if (discardLine) continue;

    if (lineLength >= LINE_BUFFER_SIZE - 1) {
      lineLength = 0;
      discardLine = true;
      continue;
    }

    lineBuffer[lineLength++] = character;
  }
}

bool isDisconnected() {
  return !heartbeatSeen || millis() - lastHeartbeatMs > HEARTBEAT_TIMEOUT_MS;
}

// CONSISTENT CUTE EYES
void drawCuteEye(
  int16_t x,
  int16_t top,
  int8_t pupilX,
  int8_t pupilY,
  uint8_t lid,
  bool blink,
  bool sparkle
) {
  const int16_t w = 36;
  const int16_t h = 27;

  display.setDrawColor(1);
  display.drawRBox(x, top, w, h, 11);

  if (!blink) {
    display.setDrawColor(0);
    display.drawDisc(x + 18 + pupilX, top + 15 + pupilY, 6);

    display.setDrawColor(1);
    display.drawDisc(x + 15 + pupilX, top + 11 + pupilY, 2);
    display.drawPixel(x + 22 + pupilX, top + 17 + pupilY);

    if (sparkle) {
      display.drawPixel(x + 8, top + 7);
      display.drawPixel(x + 27, top + 5);
    }
  }

  if (blink || lid >= h) {
    display.setDrawColor(0);
    display.drawBox(x + 1, top + 1, w - 2, h - 2);

    display.setDrawColor(1);
    display.drawLine(x + 4, top + 13, x + w - 4, top + 13);
  } else if (lid > 0) {
    display.setDrawColor(0);
    display.drawBox(x + 1, top + 1, w - 2, lid);

    display.setDrawColor(1);
    display.drawLine(x + 3, top + lid + 1, x + w - 3, top + lid + 1);
  }
}

void drawCheeks() {
  display.drawPixel(13, 47);
  display.drawPixel(16, 48);
  display.drawPixel(19, 47);

  display.drawPixel(109, 47);
  display.drawPixel(112, 48);
  display.drawPixel(115, 47);
}

// CONSISTENT NYX FACE
void drawFace() {
  const bool happy = strcmp_P(expression, PSTR("HAPPY")) == 0;
  const bool curious = strcmp_P(expression, PSTR("CURIOUS")) == 0;
  const bool focused = strcmp_P(expression, PSTR("FOCUSED")) == 0;
  const bool sleepy = strcmp_P(expression, PSTR("SLEEPY")) == 0;
  const bool alert = strcmp_P(expression, PSTR("ALERT")) == 0;
  const bool wake = strcmp_P(expression, PSTR("WAKE")) == 0;
  const bool confused = strcmp_P(expression, PSTR("CONFUSED")) == 0;
  const bool excited = strcmp_P(expression, PSTR("EXCITED")) == 0;
  const bool love = strcmp_P(expression, PSTR("LOVE")) == 0;
  const bool sad = strcmp_P(expression, PSTR("SAD")) == 0;

  const uint32_t now = millis();
  const uint16_t blinkPhase = now % 4800UL;
  const bool blink = !sleepy && !happy &&
                     (blinkPhase > 4630UL && blinkPhase < 4750UL);

  int8_t pupilX = 0;
  int8_t pupilY = 0;
  uint8_t leftLid = 0;
  uint8_t rightLid = 0;

  if (curious) {
    pupilX = 4;
    pupilY = -2;
    leftLid = 2;
  } else if (focused) {
    pupilY = 2;
    leftLid = 8;
    rightLid = 8;
  } else if (sleepy) {
    uint8_t sleepyOffset = (now / 650UL) % 3;
    leftLid = 15 + sleepyOffset;
    rightLid = 15 + sleepyOffset;
    pupilY = 2;
  } else if (alert || wake || excited) {
    pupilY = -2;
  } else if (confused) {
    pupilX = -3;
    pupilY = 1;
    rightLid = 5;
  } else if (sad) {
    pupilY = 3;
    leftLid = 5;
    rightLid = 5;
  } else {
    pupilX = static_cast<int8_t>((now / 900UL) % 3) - 1;
  }

  display.setFont(u8g2_font_5x7_tr);
  DRAW_FLASH(4, 8, "NYX");

  if (alert) {
    display.drawDisc(119, 5, 2);
  } else {
    display.drawPixel(119, 5);
  }

  if (happy || love) {
    display.drawLine(25, 33, 31, 29);
    display.drawLine(31, 29, 38, 27);
    display.drawLine(38, 27, 45, 29);
    display.drawLine(45, 29, 51, 33);

    display.drawLine(77, 33, 83, 29);
    display.drawLine(83, 29, 90, 27);
    display.drawLine(90, 27, 97, 29);
    display.drawLine(97, 29, 103, 33);
  } else {
    drawCuteEye(22, 18, pupilX, pupilY, leftLid, blink, false);
    drawCuteEye(70, 18, pupilX, pupilY, rightLid, blink, false);
  }

  if (happy || curious || wake || excited || love || sad) {
    drawCheeks();
  }

  if (happy || excited || love) {
    display.drawLine(55, 49, 59, 52);
    display.drawLine(59, 52, 64, 53);
    display.drawLine(64, 53, 69, 52);
    display.drawLine(69, 52, 73, 49);
  } else if (alert) {
    display.drawCircle(64, 51, 3);
  } else if (wake) {
    display.drawCircle(64, 51, 2);
  } else if (curious) {
    display.drawLine(59, 50, 64, 52);
    display.drawLine(64, 52, 69, 50);
  } else if (focused) {
    display.drawLine(60, 51, 64, 52);
    display.drawLine(64, 52, 68, 51);
  } else if (confused) {
    display.drawLine(59, 52, 64, 51);
    display.drawLine(64, 51, 69, 53);
  } else if (sad) {
    display.drawLine(56, 54, 64, 50);
    display.drawLine(64, 50, 72, 54);
  } else if (sleepy) {
    display.drawLine(59, 52, 64, 53);
    display.drawLine(64, 53, 69, 52);
  } else {
    display.drawLine(58, 50, 64, 52);
    display.drawLine(64, 52, 70, 50);
  }

  if (excited) {
    display.drawPixel(15, 27);
    display.drawPixel(112, 29);
    display.drawPixel(17, 31);
    display.drawPixel(110, 25);
  }

  if (love) {
    display.drawDisc(15, 42, 1);
    display.drawDisc(113, 42, 1);
  }
}

void drawNixieEye(int16_t x, int16_t y) {
  display.setDrawColor(1);
  display.drawLine(x + 3, y + 11, x + 7, y + 7);
  display.drawLine(x + 7, y + 7, x + 12, y + 6);
  display.drawLine(x + 12, y + 6, x + 17, y + 7);
  display.drawLine(x + 17, y + 7, x + 21, y + 11);
  display.drawLine(x + 4, y + 10, x + 1, y + 7);
  display.drawLine(x + 8, y + 7, x + 7, y + 4);
  display.drawLine(x + 16, y + 7, x + 17, y + 4);
  display.drawLine(x + 20, y + 10, x + 23, y + 7);
}

void drawTinyHeart(int16_t x, int16_t y) {
  display.setDrawColor(1);
  display.drawDisc(x + 2, y + 2, 2);
  display.drawDisc(x + 6, y + 2, 2);
  display.drawTriangle(x, y + 3, x + 8, y + 3, x + 4, y + 9);
}

void drawTinySparkle(int16_t x, int16_t y) {
  display.setDrawColor(1);
  display.drawVLine(x + 4, y, 9);
  display.drawHLine(x, y + 4, 9);
  display.drawPixel(x + 1, y + 1);
  display.drawPixel(x + 7, y + 7);
}

void drawGreetingFace(uint8_t bounce, bool heartAccents) {
  const int16_t top = 2 + bounce;
  drawNixieEye(28, top);
  drawNixieEye(76, top);

  display.setDrawColor(1);
  display.drawLine(20, 26 + bounce, 18, 30 + bounce);
  display.drawLine(24, 25 + bounce, 22, 30 + bounce);
  display.drawLine(28, 26 + bounce, 26, 30 + bounce);
  display.drawLine(100, 26 + bounce, 102, 30 + bounce);
  display.drawLine(104, 25 + bounce, 106, 30 + bounce);
  display.drawLine(108, 26 + bounce, 110, 30 + bounce);
  display.drawLine(56, 27 + bounce, 61, 31 + bounce);
  display.drawLine(61, 31 + bounce, 64, 32 + bounce);
  display.drawLine(64, 32 + bounce, 67, 31 + bounce);
  display.drawLine(67, 31 + bounce, 72, 27 + bounce);
  display.drawHLine(62, 30 + bounce, 5);

  if (heartAccents) {
    drawTinyHeart(14, 11 + bounce);
    drawTinyHeart(106, 11 + bounce);
  }
}

void drawGreeting() {
  const uint32_t elapsed = millis() - greetingStartedMs;
  const uint8_t stage = static_cast<uint8_t>(elapsed / GREETING_STAGE_MS);
  if (stage >= 5) return;

  const uint16_t stageElapsed = elapsed % GREETING_STAGE_MS;
  uint8_t bounce = 0;
  if (stageElapsed < 120) {
    bounce = 2 - stageElapsed / 60;
  } else if (stageElapsed < 240) {
    bounce = (stageElapsed - 120) / 60;
  }

  const bool heartAccents = stage == 0 || stage == 1 || stage == 4;
  drawGreetingFace(bounce, heartAccents);
  display.setFont(u8g2_font_5x7_tr);

  for (uint8_t line = 0; line < 2; line++) {
    strncpy_P(greetingLine, GREETING_LINES[stage][line], sizeof(greetingLine));
    greetingLine[sizeof(greetingLine) - 1] = '\0';
    if (greetingLine[0] == '\0') continue;

    const uint16_t width = display.getStrWidth(greetingLine);
    const bool decorated = line == 0 && (stage == 0 || stage == 4);
    const int16_t x = decorated
      ? (128 - width - 12) / 2
      : (128 - width) / 2;
    const bool hasSecondLine = stage == 2 || stage == 3;
    const int16_t baseline = hasSecondLine
      ? (line == 0 ? 43 : 54) + bounce
      : 49 + bounce;
    display.drawStr(x, baseline, greetingLine);

    if (decorated) {
      if (stage == 0) drawTinyHeart(x + width + 4, baseline - 8);
      else drawTinySparkle(x + width + 4, baseline - 8);
    }
  }
}

void updateGreeting() {
  if (!greetingVisible ||
      millis() - greetingStartedMs < GREETING_STAGE_MS * 5UL) {
    return;
  }

  greetingVisible = false;
  menuVisible = false;
  resultVisible = false;
  interfaceResultVisible = false;
  interfacePickerVisible = true;
  selectedMenuItem = 1;
  interfaceCursor = currentInterfaceIndex >= 0
    ? static_cast<uint8_t>(currentInterfaceIndex)
    : 0;
}

void drawStatus() {
  char row[32];

  display.setFont(u8g2_font_5x7_tr);
  DRAW_FLASH(0, 7, "NYX COMPANION");
  display.drawHLine(0, 10, 128);

  if (isDisconnected()) {
    DRAW_FLASH(0, 20, "DISCONNECTED");
  } else {
    display.drawStr(0, 20, companionState);
  }

  snprintf_P(row, sizeof(row), PSTR("PACKETS:%lu"),
           static_cast<unsigned long>(packetCount));
  display.drawStr(0, 30, row);

  snprintf_P(row, sizeof(row), PSTR("ACTIVE:%lu"),
           static_cast<unsigned long>(activeFlows));
  display.drawStr(0, 39, row);

  snprintf_P(row, sizeof(row), PSTR("DONE:%lu"),
           static_cast<unsigned long>(completedFlows));
  display.drawStr(0, 48, row);

  snprintf_P(row, sizeof(row), PSTR("ALERTS:%lu"),
           static_cast<unsigned long>(alertCount));
  display.drawStr(0, 57, row);

  display.setFont(u8g2_font_4x6_tr);
  display.drawStr(0, 64, summary);
}

void drawMenu() {
  display.setFont(u8g2_font_5x7_tr);
  DRAW_FLASH(0, 8, "NYX COMPANION");
  display.drawHLine(0, 10, 128);

  for (uint8_t i = 0; i < MENU_LENGTH; i++) {
    uint8_t top = 12 + i * 9;
    uint8_t baseline = top + 7;

    if (i == selectedMenuItem) {
      display.drawBox(0, top, 128, 9);
      display.setDrawColor(0);
    }

    copyFlashString(greetingLine, sizeof(greetingLine), MENU_LABELS[i]);
    display.drawStr(4, baseline, greetingLine);

    if (i == selectedMenuItem) {
      display.setDrawColor(1);
    }
  }
}

void drawInterfacePicker() {
  display.setFont(u8g2_font_5x7_tr);
  DRAW_FLASH(0, 8, "SELECT INTERFACE");
  display.drawHLine(0, 10, 128);

  if (interfaceCount == 0) {
    DRAW_FLASH(0, 28, "NO INTERFACES");
    DRAW_FLASH(0, 38, "AVAILABLE");
    display.setFont(u8g2_font_4x6_tr);
    DRAW_FLASH(0, 62, "BACK: MENU");
    return;
  }

  const uint8_t firstVisible =
    (interfaceCursor / INTERFACE_VISIBLE_ROWS) * INTERFACE_VISIBLE_ROWS;
  for (uint8_t row = 0; row < INTERFACE_VISIBLE_ROWS; row++) {
    const uint8_t index = firstVisible + row;
    if (index >= interfaceCount) break;

    const uint8_t top = 12 + row * 11;
    const uint8_t baseline = top + 8;
    char label[INTERFACE_NAME_SIZE + 2];
    const char marker = index == interfaceCursor
      ? '>'
      : (index == currentInterfaceIndex ? '*' : ' ');
    snprintf_P(label, sizeof(label), PSTR("%c%s"), marker, interfaceNames[index]);

    if (index == interfaceCursor) {
      display.drawBox(0, top, 128, 10);
      display.setDrawColor(0);
    }

    display.drawStr(2, baseline, label);
    if (index == interfaceCursor) {
      display.setDrawColor(1);
    }
  }

  display.setFont(u8g2_font_4x6_tr);
  DRAW_FLASH(0, 62, "UP/DN SELECT BACK");
}

void drawInterfaceResult() {
  display.setFont(u8g2_font_5x7_tr);
  DRAW_FLASH(0, 8, "INTERFACE SELECTED");
  display.drawHLine(0, 10, 128);

  if (currentInterfaceIndex < 0 ||
      currentInterfaceIndex >= static_cast<int8_t>(interfaceCount)) {
    DRAW_FLASH(0, 28, "NO INTERFACE");
    DRAW_FLASH(0, 38, "SELECTED");
  } else {
    display.drawStr(0, 28, interfaceNames[currentInterfaceIndex]);
    DRAW_FLASH(0, 42, "READY FOR NEXT CAPTURE");
  }

  display.setFont(u8g2_font_4x6_tr);
  DRAW_FLASH(0, 62, "BACK: LIST");
}

void drawMenuResult() {
  char row[32];
  display.setFont(u8g2_font_5x7_tr);
  copyFlashString(greetingLine, sizeof(greetingLine), MENU_LABELS[selectedMenuItem]);
  display.drawStr(0, 8, greetingLine);
  display.drawHLine(0, 10, 128);

  if (selectedMenuItem == 0) {
    if (isDisconnected()) DRAW_FLASH(0, 21, "SERVICE OFFLINE");
    else display.drawStr(0, 21, companionState);
    snprintf_P(row, sizeof(row), PSTR("PACKETS:%lu"),
             static_cast<unsigned long>(packetCount));
    display.drawStr(0, 31, row);
    snprintf_P(row, sizeof(row), PSTR("ACTIVE:%lu DONE:%lu"),
             static_cast<unsigned long>(activeFlows),
             static_cast<unsigned long>(completedFlows));
    display.drawStr(0, 41, row);
    snprintf_P(row, sizeof(row), PSTR("ALERTS:%lu"),
             static_cast<unsigned long>(alertCount));
    display.drawStr(0, 51, row);
  } else if (selectedMenuItem == 2) {
    if (isDisconnected()) DRAW_FLASH(0, 21, "SERVICE OFFLINE");
    else display.drawStr(0, 21, companionState);
    display.drawStr(0, 32, summary);
    snprintf_P(row, sizeof(row), PSTR("PACKETS:%lu"),
             static_cast<unsigned long>(packetCount));
    display.drawStr(0, 43, row);
    snprintf_P(row, sizeof(row), PSTR("FLOWS:%lu/%lu"),
             static_cast<unsigned long>(activeFlows),
             static_cast<unsigned long>(completedFlows));
    display.drawStr(0, 53, row);
  } else if (selectedMenuItem == 3) {
    snprintf_P(row, sizeof(row), PSTR("SIGNIFICANT:%lu"),
             static_cast<unsigned long>(alertCount));
    display.drawStr(0, 23, row);
    display.drawStr(0, 36, summary);
    if (alertCount == 0) DRAW_FLASH(0, 49, "NO ACTIVE ALERTS");
    else DRAW_FLASH(0, 49, "REVIEW DASHBOARD");
  } else {
    DRAW_FLASH(0, 23, "NYX COMPANION");
    if (isDisconnected()) DRAW_FLASH(0, 35, "BACKEND OFFLINE");
    else DRAW_FLASH(0, 35, "BACKEND CONNECTED");
    snprintf_P(row, sizeof(row), PSTR("INTERFACES:%u"),
             static_cast<unsigned int>(interfaceCount));
    display.drawStr(0, 47, row);
    DRAW_FLASH(0, 57, "SERIAL 115200");
  }

  display.setFont(u8g2_font_4x6_tr);
  DRAW_FLASH(0, 63, "BACK: MENU");
}

void setup() {
  Serial.begin(115200);

  display.begin();
  display.setContrast(190);
  greetingStartedMs = millis();

  Serial.println(F("NYX_READY"));
}

void loop() {
  readSerialInput();

  if (heartbeatSeen && millis() - lastHeartbeatMs > HEARTBEAT_TIMEOUT_MS) {
    heartbeatSeen = false;
    watchdogExpired = true;

    copyFlashString(expression, sizeof(expression), PSTR("SLEEPY"));
  }

  updateGreeting();

  if (millis() - lastDisplayFrameMs < DISPLAY_FRAME_INTERVAL_MS) {
    return;
  }

  lastDisplayFrameMs = millis();

  bool showStatus = (millis() / SCREEN_ROTATION_MS) % 2 == 1;

  display.firstPage();

  do {
    if (greetingVisible) {
      drawGreeting();
    } else if (interfacePickerVisible) {
      drawInterfacePicker();
    } else if (interfaceResultVisible) {
      drawInterfaceResult();
    } else if (resultVisible) {
      drawMenuResult();
    } else if (menuVisible) {
      drawMenu();
    } else if (showStatus) {
      drawStatus();
    } else {
      drawFace();
    }
  } while (display.nextPage());
}