
#include "sender.h"
#include "security_config.h"
#include "tomcrypt.h"
#include <Arduino.h>
#include <cstdio>
#include <cstring>

static symmetric_CTR senderCtr;

bool initializeSender(const unsigned char* iv)
{
  int cipher_id = find_cipher("twofish");

  if (cipher_id == -1) return false;

  int result = ctr_start(
    cipher_id, iv, TWOFISH_KEY, sizeof(TWOFISH_KEY),
    0, CTR_COUNTER_BIG_ENDIAN, &senderCtr
  );

  return result == CRYPT_OK;
}

bool encryptSensorData(
  float temperature,
  float humidity,
  unsigned char* ciphertext,
  unsigned long* message_length,
  unsigned long* execution_time
)
{
  char plaintext[64];

  snprintf(
    plaintext, sizeof(plaintext),
    "Temperature: %.2f C, Humidity: %.2f %%",
    temperature, humidity
  );

  unsigned long length = strlen(plaintext);

  if (length > 64) return false;

  unsigned long start_time = micros();

  int result = ctr_encrypt(
    (unsigned char*)plaintext,
    ciphertext,
    length,
    &senderCtr
  );

  *execution_time = micros() - start_time;

  if (result != CRYPT_OK) return false;

  *message_length = length;
  return true;
}
