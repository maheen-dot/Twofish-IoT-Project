
#include "receiver.h"
#include "security_config.h"
#include "tomcrypt.h"
#include <Arduino.h>
#include <cstring>

static symmetric_CTR receiverCtr;

bool initializeReceiver(const unsigned char* iv)
{
  int cipher_id = find_cipher("twofish");

  if (cipher_id == -1) return false;

  int result = ctr_start(
    cipher_id, iv, TWOFISH_KEY, sizeof(TWOFISH_KEY),
    0, CTR_COUNTER_BIG_ENDIAN, &receiverCtr
  );

  return result == CRYPT_OK;
}

bool decryptSensorData(
  const unsigned char* ciphertext,
  unsigned long message_length,
  char* decrypted_text,
  unsigned long* execution_time
)
{
  if (message_length >= 64) return false;

  unsigned long start_time = micros();

  int result = ctr_decrypt(
    ciphertext,
    (unsigned char*)decrypted_text,
    message_length,
    &receiverCtr
  );

  *execution_time = micros() - start_time;

  if (result != CRYPT_OK) return false;

  decrypted_text[message_length] = '\0';
  return true;
}

