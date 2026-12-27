#ifndef RECEIVER_H
#define RECEIVER_H

bool initializeReceiver(const unsigned char* iv);

bool decryptSensorData(
  const unsigned char* ciphertext,
  unsigned long message_length,
  char* decrypted_text,
  unsigned long* execution_time
);

#endif