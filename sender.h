#ifndef SENDER_H
#define SENDER_H

bool initializeSender(const unsigned char* iv);

bool encryptSensorData(
  float temperature,
  float humidity,
  unsigned char* ciphertext,
  unsigned long* message_length,
  unsigned long* execution_time
);

#endif