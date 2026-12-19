package scanner

var commonServices = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
	110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 139: "netbios-ssn",
	143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb",
	465: "smtps", 587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
	1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs", 2375: "docker",
	2376: "docker-tls", 3000: "http-alt", 3306: "mysql", 3389: "rdp",
	5000: "http-alt", 5432: "postgresql", 5900: "vnc", 6379: "redis",
	8000: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8443: "https-alt",
	8888: "http-alt", 9000: "sonarqube", 9090: "prometheus", 9200: "elasticsearch",
	11211: "memcached", 27017: "mongodb",
}

// guessService returns the common service name for a port number, if known.
func guessService(port int) string {
	return commonServices[port]
}
