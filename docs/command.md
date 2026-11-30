# Command

Execute shell commands on target hosts.

## Examples

```sh
# Set timeout seconds for executing commands on each target host.
$ gossh command host[1-3] -e "uptime" -t 20

# Connect target hosts by proxy server 10.16.0.1.
$ gossh command host[1-3] -e "uptime" -X 10.16.0.1

# Specify concurrency connections.
$ gossh command host[1-3] -e "uptime" -c 10

# Execute command on all target hosts except 192.168.3.165.
$ gossh command -i /path/hosts.txt -e "date" --excludes 192.168.3.165

# Exclude hosts by host pattern, host group name, or an IP/hostname/alias.
$ gossh command -i /path/hosts.txt -e "date" --excludes 192.168.3.[166-168],webserver,host1
```


