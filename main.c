#define _GNU_SOURCE

#include <arpa/inet.h>	// htons(), ntohl(), inet_pton(), inet_ntop()
#include <getopt.h>
#include <linux/if_arp.h>  // ARP
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>  // Ethernet-заголовок
#include <netinet/ip.h>	   // IP-заголовок
#include <netinet/ip6.h>   // IPv6
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>  // TCP
#include <netinet/udp.h>  // UDP-заголовок
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define COUNT_PROTOCOL 5

#define MTU 1500
#define SIZE_MESSAGE MTU + sizeof(struct ethhdr)

#define UNKNOW -1
#define NULL 0

#define ETHERNET 0
#define IPv4 1
#define IPv6 2
#define TCP 3
#define UDP 4

#define ARP 101
#define ICMP 102

#define DATA 50


#define OPT_SRC_MAC 1
#define OPT_DST_MAC 2
#define OPT_SRC_IP 3
#define OPT_DST_IP 4
#define OPT_SRC_PORT 5
#define OPT_DST_PORT 6
#define OPT_DATA 9
#define OPT_L3 12
#define OPT_L4 13
#define OPT_HELP 100
#define OPT_COUNT 101

struct filters_packet
{
	unsigned char* headers;
	unsigned char* mask_headers;
	int size;
	char check;
	char no_use;
};


struct packet
{
	int thisHeader;
	int size;
	struct packet* nextHeader;
	unsigned char* message;
};

void dump_packets(struct packet* head)
{
	struct packet* current = head;
	int packet_num = 0;

	while (current != NULL)
	{
		printf("Packet %d размером %d: ", current->thisHeader, current->size);

		for (int i = 0; i < current->size; i++)
		{
			printf("%02x ", current->message[i]);
		}

		printf("\n");
		current = current->nextHeader;
		packet_num++;
	}
}

void print_udp_fields(const unsigned char* packet)
{
	struct udphdr* udp = (struct udphdr*) packet;
	unsigned char* bytes = (unsigned char*) udp;

	printf("=== UDP ===\n");
	printf("Source port: %u ( ", ntohs(udp->source));
	for (int i = 0; i < 2; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Dest port: %u ( ", ntohs(udp->dest));
	for (int i = 2; i < 4; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Length: %u bytes ( ", ntohs(udp->len));
	for (int i = 4; i < 6; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Checksum: 0x%04x ( ", ntohs(udp->check));
	for (int i = 6; i < 8; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");
}

// TCP
void print_tcp_fields(const unsigned char* packet)
{
	struct tcphdr* tcp = (struct tcphdr*) packet;
	unsigned char* bytes = (unsigned char*) tcp;

	printf("=== TCP ===\n");
	printf("Source port: %u ( ", ntohs(tcp->source));
	for (int i = 0; i < 2; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Dest port: %u ( ", ntohs(tcp->dest));
	for (int i = 2; i < 4; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Sequence number: %u ( ", ntohl(tcp->seq));
	for (int i = 4; i < 8; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Ack number: %u ( ", ntohl(tcp->ack_seq));
	for (int i = 8; i < 12; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Data offset: %u words \n", tcp->doff);

	printf("Flags: ");
	if (tcp->fin)
		printf("FIN ");
	if (tcp->syn)
		printf("SYN ");
	if (tcp->rst)
		printf("RST ");
	if (tcp->psh)
		printf("PSH ");
	if (tcp->ack)
		printf("ACK ");
	if (tcp->urg)
		printf("URG ");
	printf("( ");
	for (int i = 12; i < 14; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Window: %u (", ntohs(tcp->window));
	for (int i = 14; i < 16; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Checksum: 0x%04x (", ntohs(tcp->check));
	for (int i = 16; i < 18; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Urgent pointer: %u (", ntohs(tcp->urg_ptr));
	for (int i = 18; i < 20; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");
}

// IPv4
void print_ipv4_fields(const unsigned char* packet)
{
	struct iphdr* ip = (struct iphdr*) packet;
	unsigned char* bytes = (unsigned char*) ip;

	printf("=== IPv4 ===\n");
	printf("Version: %u\n", ip->version);
	printf("Header length: %u bytes\n", ip->ihl * 4);
	printf("TOS: %u\n", ip->tos);

	printf("Total length: %u bytes (", ntohs(ip->tot_len));
	for (int i = 2; i < 4; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Identification: %u (", ntohs(ip->id));
	for (int i = 4; i < 6; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	unsigned short flags_frag = ntohs(ip->frag_off);
	unsigned short flags = (flags_frag & 0xE000) >> 13;
	unsigned short offset = flags_frag & 0x1FFF;
	printf("Flags: %u\n", flags);
	printf("Fragment offset: %u (", offset);
	for (int i = 6; i < 8; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("TTL: %u\n", ip->ttl);
	printf("Protocol: %u\n", ip->protocol);
	printf("Checksum: 0x%04x (", ntohs(ip->check));
	for (int i = 10; i < 12; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
	inet_ntop(AF_INET, &ip->saddr, src, INET_ADDRSTRLEN);
	inet_ntop(AF_INET, &ip->daddr, dst, INET_ADDRSTRLEN);

	printf("Source IP: %s (", src);
	for (int i = 12; i < 16; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Dest IP: %s (", dst);
	for (int i = 16; i < 20; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");
}

// ICMP
void print_icmp_fields(const unsigned char* packet)
{
	struct icmphdr* icmp = (struct icmphdr*) packet;
	unsigned char* bytes = (unsigned char*) icmp;

	printf("=== ICMP ===\n");
	printf("Type: %u\n", icmp->type);
	printf("Code: %u\n", icmp->code);
	printf("Checksum: 0x%04x (", ntohs(icmp->checksum));
	for (int i = 2; i < 4; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	const char* desc = "Other";
	switch (icmp->type)
	{
		case 0:
			desc = "Echo Reply";
			break;
		case 3:
			desc = "Destination Unreachable";
			break;
		case 8:
			desc = "Echo Request";
			break;
		case 11:
			desc = "Time Exceeded";
			break;
	}
	printf("Description: %s\n", desc);
}

// ARP
void print_arp_fields(const unsigned char* packet)
{
	struct arphdr* arp = (struct arphdr*) packet;
	unsigned char* bytes = (unsigned char*) arp;

	printf("=== ARP ===\n");
	printf("Hardware type: %u (", ntohs(arp->ar_hrd));
	for (int i = 0; i < 2; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Protocol type: 0x%04x (", ntohs(arp->ar_pro));
	for (int i = 2; i < 4; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Hardware size: %u\n", arp->ar_hln);
	printf("Protocol size: %u\n", arp->ar_pln);

	unsigned short opcode = ntohs(arp->ar_op);
	const char* op_str = opcode == 1 ? "REQUEST" : (opcode == 2 ? "REPLY" : "UNKNOWN");
	printf("Opcode: %u (%s) (", opcode, op_str);
	for (int i = 6; i < 8; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	int offset = sizeof(struct arphdr);

	printf("Sender MAC: ");
	for (int i = 0; i < arp->ar_hln; i++)
		printf("%02x%s", packet[offset + i], i < arp->ar_hln - 1 ? ":" : "");
	printf(" (");
	for (int i = 0; i < arp->ar_hln; i++)
		printf("%02x ", packet[offset + i]);
	printf(")\n");
	offset += arp->ar_hln;

	printf("Sender IP: ");
	for (int i = 0; i < arp->ar_pln; i++)
		printf("%u%s", packet[offset + i], i < arp->ar_pln - 1 ? "." : "");
	printf(" (");
	for (int i = 0; i < arp->ar_pln; i++)
		printf("%02x ", packet[offset + i]);
	printf(")\n");
	offset += arp->ar_pln;

	printf("Target MAC: ");
	for (int i = 0; i < arp->ar_hln; i++)
		printf("%02x%s", packet[offset + i], i < arp->ar_hln - 1 ? ":" : "");
	printf(" (");
	for (int i = 0; i < arp->ar_hln; i++)
		printf("%02x ", packet[offset + i]);
	printf(")\n");
	offset += arp->ar_hln;

	printf("Target IP: ");
	for (int i = 0; i < arp->ar_pln; i++)
		printf("%u%s", packet[offset + i], i < arp->ar_pln - 1 ? "." : "");
	printf(" (");
	for (int i = 0; i < arp->ar_pln; i++)
		printf("%02x ", packet[offset + i]);
	printf(")\n");
}

// IPv6
void print_ipv6_fields(const unsigned char* packet)
{
	struct ip6_hdr* ip6 = (struct ip6_hdr*) packet;
	unsigned char* bytes = (unsigned char*) ip6;

	unsigned int version = (ntohl(ip6->ip6_flow) >> 28) & 0x0F;
	unsigned int traffic_class = (ntohl(ip6->ip6_flow) >> 20) & 0xFF;
	unsigned int flow_label = ntohl(ip6->ip6_flow) & 0xFFFFF;

	printf("=== IPv6 ===\n");
	printf("Version: %u\n", version);
	printf("Traffic class: %u\n", traffic_class);
	printf("Flow label: %u\n", flow_label);

	printf("Payload length: %u bytes (", ntohs(ip6->ip6_plen));
	for (int i = 4; i < 6; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Next header: %u\n", ip6->ip6_nxt);
	printf("Hop limit: %u\n", ip6->ip6_hlim);

	char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
	inet_ntop(AF_INET6, &ip6->ip6_src, src, INET6_ADDRSTRLEN);
	inet_ntop(AF_INET6, &ip6->ip6_dst, dst, INET6_ADDRSTRLEN);

	printf("Source IPv6: %s (", src);
	for (int i = 8; i < 24; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	printf("Dest IPv6: %s (", dst);
	for (int i = 24; i < 40; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");
}

// Ethernet
void print_ethernet_fields(const unsigned char* packet)
{
	struct ether_header* eth = (struct ether_header*) packet;
	unsigned char* bytes = (unsigned char*) eth;

	printf("=== ETHERNET ===\n");

	printf("Dest MAC: %02x:%02x:%02x:%02x:%02x:%02x (",
		   eth->ether_dhost[0],
		   eth->ether_dhost[1],
		   eth->ether_dhost[2],
		   eth->ether_dhost[3],
		   eth->ether_dhost[4],
		   eth->ether_dhost[5]);
	for (int i = 0; i < 6; i++)
		printf("%02x ", eth->ether_dhost[i]);
	printf(")\n");

	printf("Src MAC: %02x:%02x:%02x:%02x:%02x:%02x (",
		   eth->ether_shost[0],
		   eth->ether_shost[1],
		   eth->ether_shost[2],
		   eth->ether_shost[3],
		   eth->ether_shost[4],
		   eth->ether_shost[5]);
	for (int i = 6; i < 12; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");

	unsigned short ethertype = ntohs(eth->ether_type);
	const char* type_str = "";
	if (ethertype == ETHERTYPE_IP)
		type_str = " (IPv4)";
	else if (ethertype == ETHERTYPE_IPV6)
		type_str = " (IPv6)";
	else if (ethertype == ETHERTYPE_ARP)
		type_str = " (ARP)";

	printf("Ethertype: %u%s (", ethertype, type_str);
	for (int i = 12; i < 14; i++)
		printf("%02x ", bytes[i]);
	printf(")\n");
}

void checkAllHeader(struct packet* pack, int message_size)
{
	int flag = 1;
	while (flag)
	{
		int proto = -1;
		int size = 0;
		switch (pack->thisHeader)
		{
			case ETHERNET:
				proto = ntohs(((struct ethhdr*) pack->message)->h_proto);
				switch (proto)
				{
					case 0x0800:
						proto = IPv4;
						size = ((struct iphdr*) (pack->message + pack->size))->ihl * 4;
						message_size -= size;
						break;
					case 0x86DD:
						proto = IPv6;
						size = sizeof(struct ip6_hdr);
						message_size -= size;
						break;
					case 0x0806:
						proto = ARP;
						size = sizeof(struct arphdr);
						message_size -= size;
						break;
					default:
						proto = UNKNOW;
						size = 0;
						break;
				}
				break;

			case IPv4:
				proto = ((struct iphdr*) pack->message)->protocol;
				// size = ((struct iphdr*) pack->message)->ihl * 4;

				switch (proto)
				{
					case 6:
						proto = TCP;
						size = ((struct tcphdr*) (pack->message + pack->size))->doff * 4;
						message_size -= size;
						break;
					case 17:
						size = sizeof(struct udphdr);
						message_size -= size;
						proto = UDP;
						break;
					case 1:
						size = sizeof(struct icmphdr);
						message_size -= size;
						proto = ICMP;
						break;
					default:
						proto = DATA;
						break;
				}
				break;

			case IPv6:
				proto = ((struct ip6_hdr*) pack->message)->ip6_nxt;
				// size = sizeof(struct ip6_hdr);
				// message_size -= size;
				switch (proto)
				{
					case 6:
						size = ((struct tcphdr*) (pack->message + pack->size))->doff * 4;
						message_size -= size;
						proto = TCP;
						break;
					case 17:
						size = sizeof(struct udphdr);
						message_size -= size;
						proto = UDP;
						break;
					default:
						proto = DATA;
						break;
				}

				break;

			case TCP:
				// size = ((struct tcphdr*) pack->message)->doff * 4;
				// message_size -= size;
				proto = DATA;
				break;

			case UDP:
				// size = sizeof(struct udphdr);
				// message_size -= size;
				proto = DATA;
				break;

			case ARP:
			case ICMP:
			case DATA:
				flag = 0;
				break;

			default:
				break;
		}
		if (flag != 0)
		{
			pack->nextHeader = calloc(1, sizeof(struct packet));
			pack->nextHeader->thisHeader = proto;
			pack->nextHeader->size = (proto == DATA) ? message_size : size;
			pack->nextHeader->nextHeader = NULL;
			pack->nextHeader->message = pack->message + pack->size;
			pack = pack->nextHeader;
		}
	}
}


int main(int arg, char* args[])
{
	int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (sock == -1)
	{
		perror("socket");
		exit(EXIT_FAILURE);
	}

	struct filters_packet filters[COUNT_PROTOCOL];

	filters[ETHERNET].headers = calloc(1, sizeof(struct ethhdr));
	filters[ETHERNET].mask_headers = calloc(1, sizeof(struct ethhdr));
	filters[ETHERNET].size = sizeof(struct ethhdr);
	filters[ETHERNET].check = 0;
	filters[ETHERNET].no_use = 1;

	filters[IPv4].headers = calloc(1, sizeof(struct iphdr));
	filters[IPv4].mask_headers = calloc(1, sizeof(struct iphdr));
	filters[IPv4].size = sizeof(struct iphdr);
	filters[IPv4].check = 0;
	filters[IPv4].no_use = 1;

	filters[IPv6].headers = calloc(1, sizeof(struct ip6_hdr));
	filters[IPv6].mask_headers = calloc(1, sizeof(struct ip6_hdr));
	filters[IPv6].size = sizeof(struct ip6_hdr);
	filters[IPv6].check = 0;
	filters[IPv6].no_use = 1;

	filters[TCP].headers = calloc(1, sizeof(struct tcphdr));
	filters[TCP].mask_headers = calloc(1, sizeof(struct tcphdr));
	filters[TCP].size = sizeof(struct tcphdr);
	filters[TCP].check = 0;
	filters[TCP].no_use = 1;

	filters[UDP].headers = calloc(1, sizeof(struct udphdr));
	filters[UDP].mask_headers = calloc(1, sizeof(struct udphdr));
	filters[UDP].size = sizeof(struct udphdr);
	filters[UDP].check = 0;
	filters[UDP].no_use = 1;

	// Опции командной строки
	static struct option long_options[] = {{"src_mac", required_argument, 0, OPT_SRC_MAC},
										   {"dst_mac", required_argument, 0, OPT_DST_MAC},
										   {"src_ip", required_argument, 0, OPT_SRC_IP},
										   {"dst_ip", required_argument, 0, OPT_DST_IP},
										   {"src_port", required_argument, 0, OPT_SRC_PORT},
										   {"dst_port", required_argument, 0, OPT_DST_PORT},
										   {"data", required_argument, 0, OPT_DATA},
										   {"l3", required_argument, 0, OPT_L3},
										   {"l4", required_argument, 0, OPT_L4},
										   {"help", no_argument, 0, OPT_HELP},
										   {0, 0, 0, 0}};

	int opt;
	char* needData = NULL;
	int flag = 1;

	while ((opt = getopt_long(arg, args, "", long_options, NULL)) != -1)
	{
		switch (opt)
		{
			case OPT_HELP:
				printf("Использование: %s [ОПЦИИ]\n\n", args[0]);
				printf("Программа для захвата и фильтрации сетевых пакетов\n");
				printf("(Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP)\n\n");
				printf("ОПЦИИ:\n");
				printf("  --src_mac XX:XX:XX:XX:XX:XX   MAC-адрес отправителя\n");
				printf("  --dst_mac XX:XX:XX:XX:XX:XX   MAC-адрес получателя\n");
				printf("  --src_ip IP.ADDR              IP-адрес отправителя (IPv4)\n");
				printf("  --dst_ip IP.ADDR              IP-адрес получателя (IPv4)\n");
				printf("  --src_port PORT               Порт отправителя (TCP/UDP, 0-65535)\n");
				printf("  --dst_port PORT               Порт получателя (TCP/UDP, 0-65535)\n");
				printf("  --l3 {IPv4|IPv6|ARP}          Протокол L3 (сетевой уровень)\n");
				printf("  --l4 {TCP|UDP|ICMP}           Протокол L4 (транспортный уровень)\n");
				printf("  --data \"СТРОКА\"               Искать текстовую строку в данных\n");
				printf("  --help                        Показать эту справку\n\n");
				printf("ПРИМЕРЫ:\n");
				printf("  %s --src_ip 192.168.1.1 --dst_port 80\n", args[0]);
				printf("  %s --l3 IPv4 --l4 TCP --dst_port 443\n", args[0]);
				printf("  %s --src_mac 08:00:27:ab:cd:ef --data \"GET\"\n", args[0]);
				exit(0);
				break;

			case OPT_DATA:
				needData = optarg;
				break;
			case OPT_SRC_MAC:
			{
				unsigned int mac[6];
				if (sscanf(optarg, "%2x:%2x:%2x:%2x:%2x:%2x", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) == 6)
				{
					for (int i = 0; i < 6; i++)
					{
						((struct ethhdr*) filters[ETHERNET].headers)->h_source[i] = (unsigned char) mac[i];
						((struct ethhdr*) filters[ETHERNET].mask_headers)->h_source[i] = 0xFF;
						filters[ETHERNET].no_use = 0;
					}
				}
				else
				{
					printf("Ошибка ввода eth.src_mac\n");
				}
				break;
			}

			case OPT_DST_MAC:
			{
				unsigned int mac[6];
				if (sscanf(optarg, "%2x:%2x:%2x:%2x:%2x:%2x", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) == 6)
				{
					for (int i = 0; i < 6; i++)
					{
						((struct ethhdr*) filters[ETHERNET].headers)->h_dest[i] = (unsigned char) mac[i];
						((struct ethhdr*) filters[ETHERNET].mask_headers)->h_dest[i] = 0xFF;
						filters[ETHERNET].no_use = 0;
					}
				}
				else
				{
					printf("Ошибка ввода eth.dst_mac\n");
				}
				break;
			}

			case OPT_SRC_IP:
			{
				struct in_addr addr;
				if (inet_pton(AF_INET, optarg, &addr) == 1)
				{
					((struct iphdr*) filters[IPv4].headers)->saddr = addr.s_addr;
					((struct iphdr*) filters[IPv4].mask_headers)->saddr = 0xFFFFFFFF;
					filters[IPv4].no_use = 0;
					printf("Установлен src_ip: %s\n", optarg);
				}
				else
				{
					printf("Ошибка: неверный формат IP-адреса '%s'\n", optarg);
				}
				break;
			}

			case OPT_DST_IP:
			{
				struct in_addr addr;
				if (inet_pton(AF_INET, optarg, &addr) == 1)
				{
					((struct iphdr*) filters[IPv4].headers)->daddr = addr.s_addr;
					((struct iphdr*) filters[IPv4].mask_headers)->daddr = 0xFFFFFFFF;
					filters[IPv4].no_use = 0;
					printf("Установлен dst_ip: %s\n", optarg);
				}
				else
				{
					printf("Ошибка: неверный формат IP-адреса '%s'\n", optarg);
				}
				break;
			}

			case OPT_SRC_PORT:
			{
				unsigned int port;
				if (sscanf(optarg, "%u", &port) == 1 && port <= 65535)
				{
					// Устанавливаем в UDP фильтр
					((struct udphdr*) filters[UDP].headers)->source = htons((unsigned short) port);
					((struct udphdr*) filters[UDP].mask_headers)->source = 0xFFFF;
					filters[UDP].no_use = 0;

					// Устанавливаем в TCP фильтр
					((struct tcphdr*) filters[TCP].headers)->source = htons((unsigned short) port);
					((struct tcphdr*) filters[TCP].mask_headers)->source = 0xFFFF;
					filters[TCP].no_use = 0;

					printf("Установлен src_port: %u (для UDP и TCP)\n", port);
				}
				else
				{
					printf("Ошибка: неверный формат порта '%s' (должен быть 0-65535)\n", optarg);
				}
				break;
			}

			case OPT_DST_PORT:
			{
				unsigned int port;
				if (sscanf(optarg, "%u", &port) == 1 && port <= 65535)
				{
					// Устанавливаем в UDP фильтр
					((struct udphdr*) filters[UDP].headers)->dest = htons((unsigned short) port);
					((struct udphdr*) filters[UDP].mask_headers)->dest = 0xFFFF;
					filters[UDP].no_use = 0;

					// Устанавливаем в TCP фильтр
					((struct tcphdr*) filters[TCP].headers)->dest = htons((unsigned short) port);
					((struct tcphdr*) filters[TCP].mask_headers)->dest = 0xFFFF;
					filters[TCP].no_use = 0;

					printf("Установлен dst_port: %u (для UDP и TCP)\n", port);
				}
				else
				{
					printf("Ошибка: неверный формат порта '%s' (должен быть 0-65535)\n", optarg);
				}
				break;
			}

			case OPT_L3:  // l3 протокол
			{
				if (strcmp(optarg, "IPv4") == 0)
				{
					((struct ethhdr*) filters[ETHERNET].headers)->h_proto = htons(0x0800);
					((struct ethhdr*) filters[ETHERNET].mask_headers)->h_proto = 0xFFFF;
					filters[ETHERNET].no_use = 0;

					filters[IPv4].no_use = 1;

					printf("Установлен L3 протокол: IPv4\n");
				}
				else if (strcmp(optarg, "IPv6") == 0)
				{
					((struct ethhdr*) filters[ETHERNET].headers)->h_proto = htons(0x86DD);
					((struct ethhdr*) filters[ETHERNET].mask_headers)->h_proto = 0xFFFF;
					filters[ETHERNET].no_use = 0;

					filters[IPv6].no_use = 1;

					printf("Установлен L3 протокол: IPv6\n");
				}
				else if (strcmp(optarg, "ARP") == 0)
				{
					((struct ethhdr*) filters[ETHERNET].headers)->h_proto = htons(0x0806);
					((struct ethhdr*) filters[ETHERNET].mask_headers)->h_proto = 0xFFFF;
					filters[ETHERNET].no_use = 0;

					filters[IPv4].no_use = 1;
					filters[IPv6].no_use = 1;

					printf("Установлен L3 протокол: ARP\n");
				}
				else
				{
					printf("Ошибка: параметр l3 может быть 'IPv4', 'IPv6' или 'ARP'\n");
				}
				break;
			}

			case OPT_L4:  // l4 протокол
			{
				if (strcmp(optarg, "TCP") == 0)
				{
					((struct iphdr*) filters[IPv4].headers)->protocol = 6;
					((struct iphdr*) filters[IPv4].mask_headers)->protocol = 0xFF;
					filters[IPv4].no_use = 0;


					((struct ip6_hdr*) filters[IPv6].headers)->ip6_nxt = 6;
					((struct ip6_hdr*) filters[IPv6].mask_headers)->ip6_nxt = 0xFF;
					filters[IPv6].no_use = 0;

					filters[UDP].no_use = 1;

					printf("Установлен L4 протокол: TCP\n");
				}
				else if (strcmp(optarg, "UDP") == 0)
				{
					((struct iphdr*) filters[IPv4].headers)->protocol = 17;
					((struct iphdr*) filters[IPv4].mask_headers)->protocol = 0xFF;
					filters[IPv4].no_use = 0;

					((struct ip6_hdr*) filters[IPv6].headers)->ip6_nxt = 17;
					((struct ip6_hdr*) filters[IPv6].mask_headers)->ip6_nxt = 0xFF;
					filters[IPv6].no_use = 0;

					filters[TCP].no_use = 1;

					printf("Установлен L4 протокол: UDP\n");
				}
				else if (strcmp(optarg, "ICMP") == 0)
				{
					((struct iphdr*) filters[IPv4].headers)->protocol = 1;
					((struct iphdr*) filters[IPv4].mask_headers)->protocol = 0xFF;
					filters[IPv4].no_use = 0;

					filters[IPv6].no_use = 1;
					filters[TCP].no_use = 1;
					filters[UDP].no_use = 1;

					printf("Установлен L4 протокол: ICMP\n");
				}
				else
				{
					printf("Ошибка: параметр l4 может быть 'TCP', 'UDP' или 'ICMP'\n");
				}
				break;
			}

			default:
				printf("%d кто я?\n", opt);
				break;
		}
	}

	struct sockaddr_ll server_addr;
	socklen_t saddr_len = sizeof(server_addr);

	unsigned char* message = calloc(SIZE_MESSAGE, sizeof(char));

	struct packet* pack;
	pack = calloc(1, sizeof(struct packet));

	flag = 1;
	while (flag)
	{
		memset(message, 0, SIZE_MESSAGE);
		int sizeM = recvfrom(sock, message, SIZE_MESSAGE, 0, (struct sockaddr*) &server_addr, &saddr_len);

		printf("Получено %d байт: ", sizeM);
		for (int i = 0; i < sizeM; i++)
		{
			printf("%02x ", (unsigned char) message[i]);
		}
		printf("\n\n");


		pack->nextHeader = NULL;
		pack->message = message;
		pack->size = sizeof(struct ethhdr);
		pack->thisHeader = ETHERNET;

		checkAllHeader(pack, sizeM - pack->size);
		// dump_packets(pack);
		struct packet* newHead = pack;

		int switchFlag = 1;
		while (newHead)
		{
			switch (newHead->thisHeader)
			{
				case ETHERNET:
					break;
				case IPv4:
					if (filters[IPv6].no_use == 0 && filters[IPv4].no_use == 0)
					{
						filters[IPv6].no_use = 1;
					}
					break;
				case IPv6:
					if (filters[IPv6].no_use == 0 && filters[IPv4].no_use == 0)
					{
						filters[IPv4].no_use = 1;
					}
					break;
				case UDP:
					if (filters[UDP].no_use == 0 && filters[TCP].no_use == 0)
					{
						filters[TCP].no_use = 1;
					}
					break;
				case TCP:
					if (filters[UDP].no_use == 0 && filters[TCP].no_use == 0)
					{
						filters[UDP].no_use = 1;
					}
					break;
				default:
					break;
			}
			newHead = newHead->nextHeader;
		}
		newHead = pack;
		for (int i = 0; i < COUNT_PROTOCOL; i++)
		{
			filters[i].check = !filters[i].no_use;
		}

		int find = 1;
		while (newHead)
		{
			if (filters[newHead->thisHeader].no_use == 1)
			{
				filters[newHead->thisHeader].check = 0;
				newHead = newHead->nextHeader;
				continue;
			}

			if (filters[newHead->thisHeader].check == 0)
			{
				filters[newHead->thisHeader].check = 0;
				newHead = newHead->nextHeader;
				continue;
			}

			if (newHead->thisHeader > COUNT_PROTOCOL)
				break;
			for (int j = 0; j < filters[newHead->thisHeader].size; j++)
			{
				if ((newHead->message[j] & ((unsigned char*) filters[newHead->thisHeader].mask_headers)[j]) !=
					((unsigned char*) filters[newHead->thisHeader].headers)[j])
				{
					find = 0;
					break;
				}
			}


			if (find == 0)
			{
				break;
			}
			else
			{
				filters[newHead->thisHeader].check = 0;
				newHead = newHead->nextHeader;
			}
		}
		newHead = pack;
		for (int i = 0; i < COUNT_PROTOCOL; i++)
		{
			if (filters[i].check == 1 && filters[i].no_use == 0)
			{
				printf("Не, не подходит. %d\n", i);
				find = 0;
			}
		}

		if (find == 0)
		{
			continue;
		}
		else
		{
			int findData = 0;
			// printf("поиск1\n");
			if (needData != NULL)
			{
				// printf("поиск2\n");
				while (newHead != NULL)
				{
					// printf("1-%d\n", newHead->thisHeader);
					if (newHead->thisHeader == DATA)
					{
						break;
					}
					// printf("2-%d\n", newHead->thisHeader);
					newHead = newHead->nextHeader;
				}

				// printf("поиск3\n");
				if (newHead == NULL)
				{
					continue;
				}
				// printf("3-%d\n", newHead->thisHeader);
				char* dataLayer = newHead->message;
				// printf("поиск4\n");
				// printf("%d и %d\n", newHead->size, (int) strlen(needData));
				if (newHead->size < (int) strlen(needData))
				{
					continue;
				}

				// printf("поиск5\n");
				for (int h = 0; h <= newHead->size - strlen(needData); h++)
				{
					// printf("%.*s и %.*s\n", strlen(needData), dataLayer, strlen(needData), needData);
					if (memcmp(dataLayer, needData, strlen(needData)) == 0)
					{
						findData = 1;
						break;
					}
					dataLayer++;
				}
			}
			else
			{
				findData = 1;
			}
			if (findData == 1)
			{
				printf("кадр найден!\n\n");
				break;
			}
		}
	}

	dump_packets(pack);
	while (pack)
	{
		switch (pack->thisHeader)
		{
			case ETHERNET:
				print_ethernet_fields(pack->message);
				break;
			case IPv4:
				print_ipv4_fields(pack->message);
				break;
			case IPv6:
				print_ipv6_fields(pack->message);
				break;
			case ARP:
				print_arp_fields(pack->message);
				break;
			case TCP:
				print_tcp_fields(pack->message);
				break;
			case UDP:
				print_udp_fields(pack->message);
				break;
			case ICMP:
				print_icmp_fields(pack->message);
				break;
			case DATA:
				printf("data: %.*s\n", pack->size, pack->message);
				break;
			default:
				printf("idk %d\n", pack->thisHeader);
				break;
		}
		printf("\n");
		pack = pack->nextHeader;
	}
	return 0;
}