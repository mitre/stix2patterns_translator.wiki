# SMB Network Traffic Extension

There are several analytics in [CAR](https://car.mitre.org/wiki/Data_Model), for example, which query SMB2 information extracted from network captures. We propose that STIX add a standard SMB2 extension object for network traffic objects. The following is an example of a use case using the CAR data model and pseudocode:

```
flow = search Flow:Message
smb_write = filter flow where (dest_port == "445" and protocol == "smb.write_pipe")
smb_write.pipe_name = smb_write.proto_info.pipe_name
output smb_write
```

The equivalent STIX code may look something like the following:

```
[ network-traffic:dst_port = 445 AND network-traffic:protocols[*] = 'microsoft-ds' 
AND 
network-traffic:extensions.smb2-ext.command = 'write' 
AND
network-traffic:extensions.smb2-ext.path MATCHES '^\\\\\.\\pipe\\' ]
```

# Properties

The syntax for extensions is well-defined, so only the properties need to be established. The following is a table of the relevant properties from an SMB2 message.

Field | Description | Values (SMB2)  
------|-------------|--------------
command | The opcode for the command being issued | NEGOTIATE, SESSION\_SETUP, LOGOFF, TREE\_CONNECT, TREE\_DISCONNECT, CREATE, CLOSE, FLUSH, READ, WRITE, LOCK, IOCTL, CANCEL, ECHO, QUERY\_DIRECTORY, CHANGE\_NOTIFY, QUERY\_INFO, SET\_INFO, OPLOCK\_BREAK
response | Determines whether the packet is reponse or request (based on SMB2 response flag SMB2\_FLAGS\_SERVER\_TO\_REDIR) | _boolean_
path | The file/pipe read, written, etc. This is actually a constructed field. During a connection, the filename is given, and then a negotiated *file\_id* is used for the rest of the session. | _string_
length | The length of object being written or read | _integer_
offset | The offset within the object being written or read | _integer_
status | The status code for the packet (Windows NTSTATUS type) | There are many, some examples include: STATUS\_SUCCESS, STATUS\_NO\_SUCH\_FILE, STATUS\_ACCESS\_DENIED, STATUS\_LOGON\_FAILURE, STATUS\_NOT\_SUPPORTED, STATUS\_CANCELLED, etc
file\_id | Negotiated id for a file or pipe. May be necessary if *file\_id* is not connected to its *path* during data collection. | _integer_
tree\_id | Negotiated id for a share. May be necessary if *tree\_id* is not connected to its *path* during data collection. | _integer_


#### References

[[MS-SMB2]: Server Message Block (SMB) Protocol Versions 2 and 3](https://msdn.microsoft.com/en-us/library/cc246482.aspx)

[NAP-3 Microsoft SMB Troubleshooting - Rolf Leutert](https://sharkfestus.wireshark.org/sharkfest.13/presentations/NAP-03_Microsoft-SMB-Troubleshooting_Rolf-Leutert.pdf)

[SMB2 - The Wireshark Wiki](https://wiki.wireshark.org/SMB2)
