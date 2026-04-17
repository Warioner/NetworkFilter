Сетевой анализатор.
При запуске указываются фильтры, после чего происходит поиск 1 кадра, удовлетворяющего заданным параметрам. При нахождении- подробный вывод по полям его заголовков.
Пример вывода:
```
Получено 211 байт: 56 54 8d c1 ac d3 5e d8 13 bf e6 9e 08 00 45 00 00 c5 75 a5 40 00 40 06 6c 62 ac 13 00 02 ac 13 00 03 19 2b c5 d8 2c 4a f6 57 07 da 52 c9 80 18 00 49 58 e3 00 00 01 01 08 0a eb be 56 87 b4 4f 91 cd 17 03 03 00 8c 2e 23 cb 40 1a d0 66 c0 39 ce ae 5d 97 45 74 53 1e 93 04 e9 40 03 42 94 4b e8 33 80 e7 3f 58 4a 75 9a f7 16 b3 6e b5 f9 4d 60 95 63 40 3b 0e 18 ae 53 4a e7 80 da 45 d5 7b 4f ef 68 17 8b d1 cc af 3f 7a 19 b2 0b b0 02 a2 98 ed 30 d0 98 b9 5c 29 b6 eb 84 02 8c 87 aa 8f d7 c0 94 f7 23 ee 4e 2c 75 0a 30 30 cc f4 9a 50 c3 5b 65 3c 17 84 71 26 34 95 d6 de b9 2b 5b e6 44 2a 5b 6c 16 40 ef 43 de 6b 80 a8 90 08 f4 13 59 f9 f2 

кадр найден!
Packet 0 размером 14: 56 54 8d c1 ac d3 5e d8 13 bf e6 9e 08 00 
Packet 1 размером 20: 45 00 00 c5 75 a5 40 00 40 06 6c 62 ac 13 00 02 ac 13 00 03 
Packet 3 размером 32: 19 2b c5 d8 2c 4a f6 57 07 da 52 c9 80 18 00 49 58 e3 00 00 01 01 08 0a eb be 56 87 b4 4f 91 cd 
Packet 50 размером 145: 17 03 03 00 8c 2e 23 cb 40 1a d0 66 c0 39 ce ae 5d 97 45 74 53 1e 93 04 e9 40 03 42 94 4b e8 33 80 e7 3f 58 4a 75 9a f7 16 b3 6e b5 f9 4d 60 95 63 40 3b 0e 18 ae 53 4a e7 80 da 45 d5 7b 4f ef 68 17 8b d1 cc af 3f 7a 19 b2 0b b0 02 a2 98 ed 30 d0 98 b9 5c 29 b6 eb 84 02 8c 87 aa 8f d7 c0 94 f7 23 ee 4e 2c 75 0a 30 30 cc f4 9a 50 c3 5b 65 3c 17 84 71 26 34 95 d6 de b9 2b 5b e6 44 2a 5b 6c 16 40 ef 43 de 6b 80 a8 90 08 f4 13 59 f9 f2 
=== ETHERNET ===
Dest MAC: 56:54:8d:c1:ac:d3 (56 54 8d c1 ac d3 )
Src MAC: 5e:d8:13:bf:e6:9e (5e d8 13 bf e6 9e )
Ethertype: 2048 (IPv4) (08 00 )

=== IPv4 ===
Version: 4
Header length: 20 bytes
TOS: 0
Total length: 197 bytes (00 c5 )
Identification: 30117 (75 a5 )
Flags: 2
Fragment offset: 0 (40 00 )
TTL: 64
Protocol: 6
Checksum: 0x6c62 (6c 62 )
Source IP: 172.19.0.2 (ac 13 00 02 )
Dest IP: 172.19.0.3 (ac 13 00 03 )

=== TCP ===
Source port: 6443 (19 2b )
Dest port: 50648 (c5 d8 )
Sequence number: 743110231 (2c 4a f6 57 )
Ack number: 131748553 (07 da 52 c9 )
Data offset: 8 words (32 bytes)
Flags: PSH ACK (80 18 )
Window: 73 (00 49 )
Checksum: 0x58e3 (58 e3 )
Urgent pointer: 0 (00 00 )

data: 
```

Информация о фильтрах:
./a.out --help
