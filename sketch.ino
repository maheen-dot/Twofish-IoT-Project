#include <esp_system.h>
#include "DHTesp.h"
#include "tomcrypt.h"
#include "sender.h"
#include "receiver.h"
#include "security_config.h"
#include "hmac_util.h"

#define DHT_PIN 15

DHTesp dht;
#define BENCHMARK_SAMPLES 20

unsigned long totalEncryptionTime = 0;
unsigned long totalDecryptionTime = 0;
unsigned int sampleCount = 0;
unsigned char iv[16];
uint32_t sequenceNumber = 0;

void benchmarkMessageSizes()
{
  const int messageSizes[] = {16, 32, 64};
  const int samples = 20;

  int cipher_id = find_cipher("twofish");

  static unsigned char testIV[16];

  memcpy(testIV, iv, 16);

  static unsigned char plaintext[64];

  for (int i = 0; i < 64; i++) {
    plaintext[i] = 'A' + (i % 26);
  }

  Serial.println("\n===== MESSAGE SIZE BENCHMARK =====");

  for (int sizeIndex = 0; sizeIndex < 3; sizeIndex++) {

    int messageLength = messageSizes[sizeIndex];

    static symmetric_CTR encCtr;
    static symmetric_CTR decCtr;

    int encResult = ctr_start(
      cipher_id, testIV, TWOFISH_KEY,
      sizeof(TWOFISH_KEY), 0,
      CTR_COUNTER_BIG_ENDIAN, &encCtr
    );

    int decResult = ctr_start(
      cipher_id, testIV, TWOFISH_KEY,
      sizeof(TWOFISH_KEY), 0,
      CTR_COUNTER_BIG_ENDIAN, &decCtr
    );

    if (encResult != CRYPT_OK || decResult != CRYPT_OK) {
      Serial.println("CTR initialization failed!");
      return;
    }

    unsigned long totalEncTime = 0;
    unsigned long totalDecTime = 0;

    static unsigned char ciphertext[64];
    static unsigned char recovered[64];

    for (int sample = 0; sample < samples; sample++) {

      unsigned long startTime = micros();

      int result = ctr_encrypt(
        plaintext, ciphertext,
        messageLength, &encCtr
      );

      unsigned long encTime = micros() - startTime;

      if (result != CRYPT_OK) {
        Serial.println("Encryption failed!");
        ctr_done(&encCtr);
        ctr_done(&decCtr);
        return;
      }

      startTime = micros();

      result = ctr_decrypt(
        ciphertext, recovered,
        messageLength, &decCtr
      );

      unsigned long decTime = micros() - startTime;

      if (result != CRYPT_OK ||
          memcmp(plaintext, recovered, messageLength) != 0) {
        Serial.println("Decryption or verification failed!");
        ctr_done(&encCtr);
        ctr_done(&decCtr);
        return;
      }

      totalEncTime += encTime;
      totalDecTime += decTime;
    }

    Serial.print("\nMessage size: ");
    Serial.print(messageLength);
    Serial.println(" bytes");

    Serial.print("Average encryption: ");
    Serial.print(totalEncTime / samples);
    Serial.println(" microseconds");

    Serial.print("Average decryption: ");
    Serial.print(totalDecTime / samples);
    Serial.println(" microseconds");

    ctr_done(&encCtr);
    ctr_done(&decCtr);
  }

  Serial.println("\n==================================");
}


void benchmarkKeySizes()
{
  const int keySizes[] = {16, 24, 32};
  const int samples = 20;
  const int messageLength = 32;

  int cipher_id = find_cipher("twofish");

  static unsigned char testIV[16];

  for (int i = 0; i < 16; i++) {
    testIV[i] = i;
  }

  static unsigned char plaintext[32];

  for (int i = 0; i < messageLength; i++) {
    plaintext[i] = 'A' + (i % 26);
  }

  Serial.println("\n===== KEY SIZE BENCHMARK =====");

  for (int keyIndex = 0; keyIndex < 3; keyIndex++) {

    int keyLength = keySizes[keyIndex];

    static unsigned char testKey[32];

    for (int i = 0; i < keyLength; i++) {
      testKey[i] = i + 1;
    }
    static symmetric_CTR encCtr;
    static symmetric_CTR decCtr;

    int encResult = ctr_start(
      cipher_id, testIV, testKey,
      keyLength, 0,
      CTR_COUNTER_BIG_ENDIAN, &encCtr
    );

    int decResult = ctr_start(
      cipher_id, testIV, testKey,
      keyLength, 0,
      CTR_COUNTER_BIG_ENDIAN, &decCtr
    );

    if (encResult != CRYPT_OK || decResult != CRYPT_OK) {
      Serial.println("CTR initialization failed!");
      return;
    }

    unsigned long totalEncTime = 0;
    unsigned long totalDecTime = 0;

    static unsigned char ciphertext[32];
    static unsigned char recovered[32];

    for (int sample = 0; sample < samples; sample++) {

      unsigned long startTime = micros();

      int result = ctr_encrypt(
        plaintext, ciphertext,
        messageLength, &encCtr
      );

      unsigned long encTime = micros() - startTime;

      if (result != CRYPT_OK) {
        Serial.println("Encryption failed!");
        ctr_done(&encCtr);
        ctr_done(&decCtr);
        return;
      }

      startTime = micros();

      result = ctr_decrypt(
        ciphertext, recovered,
        messageLength, &decCtr
      );

      unsigned long decTime = micros() - startTime;

      if (result != CRYPT_OK ||
          memcmp(plaintext, recovered, messageLength) != 0) {
        Serial.println("Decryption or verification failed!");
        ctr_done(&encCtr);
        ctr_done(&decCtr);
        return;
      }

      totalEncTime += encTime;
      totalDecTime += decTime;
    }

    Serial.print("\nKey size: ");
    Serial.print(keyLength * 8);
    Serial.println(" bits");

    Serial.print("Average encryption: ");
    Serial.print(totalEncTime / samples);
    Serial.println(" microseconds");

    Serial.print("Average decryption: ");
    Serial.print(totalDecTime / samples);
    Serial.println(" microseconds");

    ctr_done(&encCtr);
    ctr_done(&decCtr);
  }

  Serial.println("\n==============================");
}

void benchmarkKeySetup()
{
  const int keySizes[] = {16, 24, 32};

  int cipher_id = find_cipher("twofish");

  if (cipher_id == -1) {
    Serial.println("Twofish cipher not found!");
    return;
  }

  unsigned char testIV[16];

  for (int i = 0; i < 16; i++) {
    testIV[i] = i;
  }

  unsigned char testKey[32];

  Serial.println("\n===== KEY SETUP BENCHMARK =====");

  for (int keyIndex = 0; keyIndex < 3; keyIndex++) {

    int keyLength = keySizes[keyIndex];

    for (int i = 0; i < keyLength; i++) {
      testKey[i] = i + 1;
    }

    symmetric_CTR setupCtr;

    unsigned long startTime = micros();

    int result = ctr_start(
      cipher_id,
      testIV,
      testKey,
      keyLength,
      0,
      CTR_COUNTER_BIG_ENDIAN,
      &setupCtr
    );

    unsigned long setupTime = micros() - startTime;

    if (result != CRYPT_OK) {
      Serial.println("Key setup failed!");
      return;
    }

    Serial.print("\nKey size: ");
    Serial.print(keyLength * 8);
    Serial.println(" bits");

    Serial.print("Key setup time: ");
    Serial.print(setupTime);
    Serial.println(" microseconds");

    ctr_done(&setupCtr);
  }

  Serial.println("==============================");
}


void measureStackUsage()
{
  UBaseType_t remainingStack = uxTaskGetStackHighWaterMark(NULL);

  uint32_t totalStack = getArduinoLoopTaskStackSize();

  uint32_t peakStackUsed = totalStack - remainingStack;

  Serial.println("\n===== STACK USAGE ANALYSIS =====");

  Serial.printf("Total allocated stack: %u bytes\n",
                (unsigned int)totalStack);

  Serial.printf("Minimum remaining stack: %u bytes\n",
                (unsigned int)remainingStack);

  Serial.printf("Approximate peak stack used: %u bytes\n",
                (unsigned int)peakStackUsed);

  Serial.println("================================");
}
void setup()
{
  setCpuFrequencyMhz(240);
  Serial.begin(115200);

  Serial.println("\n===== TWOFiSH MEMORY ANALYSIS =====");

  Serial.printf("Free heap before initialization: %u bytes\n",
                ESP.getFreeHeap());

  Serial.printf("Firmware size: %u bytes\n", ESP.getSketchSize());
  Serial.printf("Total Flash: %u bytes\n", ESP.getFlashChipSize());
  Serial.printf("Total Heap: %u bytes\n", ESP.getHeapSize());

  dht.setup(DHT_PIN, DHTesp::DHT22);

  Serial.printf("Free heap after DHT22 initialization: %u bytes\n",
                ESP.getFreeHeap());

  Serial.println("DHT22 Sensor Initialized");

  register_cipher(&twofish_desc);

  if (find_cipher("twofish") == -1) {
    Serial.println("Twofish registration failed!");
    return;
  }

  Serial.println("Twofish registered successfully!");

  if (twofish_test() != CRYPT_OK) {
    Serial.println("Twofish self-test FAILED!");
    return;
  }

  Serial.println("Twofish self-test PASSED!");
  // Generate a random 128-bit IV
for (int i = 0; i < 16; i += 4) {
  uint32_t randomValue = esp_random();

  iv[i]     = (randomValue >> 24) & 0xFF;
  iv[i + 1] = (randomValue >> 16) & 0xFF;
  iv[i + 2] = (randomValue >> 8) & 0xFF;
  iv[i + 3] = randomValue & 0xFF;
}

Serial.print("Generated IV: ");

for (int i = 0; i < 16; i++) {
  if (iv[i] < 16) Serial.print("0");
  Serial.print(iv[i], HEX);
  Serial.print(" ");
}

Serial.println();

  if (!initializeSender(iv)) {
    Serial.println("Sender initialization failed!");
    return;
  }

  Serial.println("Sender initialized successfully!");

  if (!initializeReceiver(iv)) {
    Serial.println("Receiver initialization failed!");
    return;
  }

  Serial.println("Receiver initialized successfully!");

  benchmarkMessageSizes();
  benchmarkKeySizes();
  benchmarkKeySetup();

  Serial.printf("Free heap after Twofish initialization: %u bytes\n",
                ESP.getFreeHeap());

  Serial.println("==============================");
}

void loop()
{
  TempAndHumidity data = dht.getTempAndHumidity();

  if (dht.getStatus() != 0) {
    Serial.println(dht.getStatusString());
    delay(2000);
    return;
  }

  static unsigned char ciphertext[64];
  char decrypted_text[64];

  unsigned long message_length = 0;
  unsigned long encryption_time = 0;
  unsigned long decryption_time = 0;

  Serial.println("\n--- SENDER ---");

  Serial.print("Temperature: ");
  Serial.print(data.temperature);
  Serial.println(" C");

  Serial.print("Humidity: ");
  Serial.print(data.humidity);
  Serial.println(" %");

  if (encryptSensorData(
        data.temperature,
        data.humidity,
        ciphertext,
        &message_length,
        &encryption_time
      )) {

    Serial.print("Ciphertext: ");

    for (unsigned long i = 0; i < message_length; i++) {
      if (ciphertext[i] < 16) Serial.print("0");
      Serial.print(ciphertext[i], HEX);
      Serial.print(" ");
    }

    Serial.println();

    Serial.print("Encryption time: ");
    Serial.print(encryption_time);
    Serial.println(" microseconds");

    // Sender: authenticate the ciphertext
    unsigned char tag[TAG_LENGTH];
    unsigned long startTime = micros();
    bool tagCreated = computeTag(HMAC_KEY, sizeof(HMAC_KEY), iv, sequenceNumber,
                                 ciphertext, message_length, tag);
    unsigned long tagTime = micros() - startTime;

    if (!tagCreated) {
      Serial.println("HMAC generation failed!");
      delay(2000);
      return;
    }

    Serial.print("HMAC time: ");
    Serial.print(tagTime);
    Serial.println(" microseconds");

    Serial.println("\n--- RECEIVER ---");

    // Receiver: verify the tag BEFORE decrypting
    unsigned char expectedTag[TAG_LENGTH];
    startTime = micros();
    bool authentic = computeTag(HMAC_KEY, sizeof(HMAC_KEY), iv, sequenceNumber,
                                ciphertext, message_length, expectedTag)
                     && tagsMatch(tag, expectedTag);
    unsigned long verifyTime = micros() - startTime;

    if (!authentic) {
      Serial.println("HMAC check FAILED, message rejected!");
      delay(2000);
      return;
    }

    Serial.print("HMAC verified in ");
    Serial.print(verifyTime);
    Serial.println(" microseconds");

    // Tamper demo: change one bit in a copy and check that it is rejected
    unsigned char tampered[64];
    memcpy(tampered, ciphertext, message_length);
    tampered[0] ^= 0x01;
    bool accepted = computeTag(HMAC_KEY, sizeof(HMAC_KEY), iv, sequenceNumber,
                               tampered, message_length, expectedTag)
                    && tagsMatch(tag, expectedTag);
    Serial.println(accepted ? "Tamper test FAILED" : "Tamper test: modified message rejected");

    sequenceNumber++;

    Serial.flush();  // finish printing so it does not affect the timing

    if (decryptSensorData(
          ciphertext,
          message_length,
          decrypted_text,
          &decryption_time
        )) {

      Serial.print("Recovered message: ");
      Serial.println(decrypted_text);

      Serial.print("Decryption time: ");
      Serial.print(decryption_time);
      Serial.println(" microseconds");
      totalEncryptionTime += encryption_time;
totalDecryptionTime += decryption_time;

sampleCount++;

if (sampleCount == BENCHMARK_SAMPLES) {

  Serial.println("\n===== BENCHMARK RESULTS =====");

  Serial.print("Total samples: ");
  Serial.println(sampleCount);

  Serial.print("Average encryption time: ");
  Serial.print(totalEncryptionTime / BENCHMARK_SAMPLES);
  Serial.println(" microseconds");

  Serial.print("Average decryption time: ");
  Serial.print(totalDecryptionTime / BENCHMARK_SAMPLES);
  Serial.println(" microseconds");

  Serial.println("=============================");

  sampleCount = 0;
  totalEncryptionTime = 0;
  totalDecryptionTime = 0;
}

    } else {
      Serial.println("Decryption failed!");
    }

  } else {
    Serial.println("Encryption failed!");
  }
  measureStackUsage();
  delay(2000);
}
