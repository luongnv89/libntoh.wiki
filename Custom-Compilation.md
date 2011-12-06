Once you now how to compile the library you are ready to customize some parameters. To change the value of a definition, you should specify the modification when calling to cmake:

`$ cmake .. -D<NAME>=<VALUE>`

### _**IPv4 Defragmentation Parameters**_
* **MIN_FRAGMENT_LENGTH**: Defines the minimun data length inside an IPv4 fragment.
    * _Default:_ 576 bytes as recommends RFC 791

* **MAX_DATAGRAM_LENGTH**: Defines the maximum data length for a defragmented IPv4 datagram
    * _Default:_ 65535 bytes

* **DEFAULT_IPV4_FRAGMENT_TIMEOUT**: Defines the maximum idle time for an IPv4 flow
    * _Default:_ 15 (s) as recommends RFC 791

* **DEFAULT_IPV4_MAX_FLOWS**: Defines the maximum numbers of IPv4 flows that can be stored in a session
    * _Default:_ 1024

* **DEFAULT_IPV4_MAX_FRAGMENTS**: Defines the maximum amount of memory that can be used to store IPv4 fragments in a session
    * _Default:_ 12 MB


***

### _**TCP Reassembly Parameters**_
* **DEFAULT_TCP_MAX_STREAMS**: Defines the maximum numbers of TCP streams that can be stored in a session
    * _Default:_ 1024

* **DEFAULT_TCP_SYN_RETRIES**: Defines the maximum retries of TCP segments with SYN flag enabled at the begining of a connection
    * _Default:_ 5 as specifies the Linux Kernel

* **DEFAULT_TCP_SYNACK_RETRIES**: Defines the maximum retries of TCP segments with SYN+ACK flags enabled at the begining of a connection
    * _Default:_ 5 as specifies the Linux Kernel

* **DEFAULT_TCP_SYNSENT_TIMEOUT**: Defines the maximum idle time waiting for a SYN+ACK confirmation, at the begining of a connection
    * _Default:_ 5 (s)

* **DEFAULT_TCP_SYNRCV_TIMEOUT**: Defines the maximum idle time waiting for a ACK confirmation, at the begining of a connection
    * _Default:_ 5 (s)

* **DEFAULT_TCP_ESTABLISHED_TIMEOUT**: Defines the maximum idle time for an established connection. (Maximum Segment Life)
    * _Default:_ 60 (s) as specifies the Linux Kernel (BSD Kernel specifies 30s)

* **DEFAULT_TCP_FINWAIT2_TIMEOUT**: Defines the maximum idle time to hold a connection in FINWAIT2 status (closing)
    * _Default:_ 60 (s) as specifies the Linux Kernel

* **DEFAULT_TCP_TIMEWAIT_TIMEOUT**: Defines the maximum idle time to hold a connection in TIMEWAIT status ("closed")
    * _Default:_ 2 * DEFAULT_TCP_ESTABLISHED_TIMEOUT

* **DEFAULT_TCP_MAX_TIMEWAIT_STREAMS**: Defines the maximum numbers of connection that can be stored with TIMEWAIT status
    * _Default:_ DEFAULT_TCP_MAX_STREAMS / 3


***
So if you want to change the value of _DEFAULT_TCP_MAX_STREAMS_ to 2048 and _DEFAULT_TCP_SYN_RETRIES_ to 1, you should type:

`$ cmake .. -DDEFAULT_TCP_MAX_STREAMS=2048 -DDEFAULT_TCP_SYN_RETRIES=1`

**Note:** As you have noticed, there is no definition to specify the maximum amount of TCP segments in a stream. Don't panic this can be added in the future, however libntoh uses a TCP feature (TCP Window) forbidding to store more bytes than specified in the window. So, let's assume a TCP window of 1K. If a new segment arrives and there is no space to store it, queued segments will be sent to let the new segment to be stored, so we will never have more than 1K in a queue. On the other hand, if we have a window of 1K and restrict the queue to not to store more than 512 segments (it's only an example), the connection will be possibly corrupted, so let's rely on TCP Window to do the work!