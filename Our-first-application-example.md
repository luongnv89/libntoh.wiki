### _Source code template_

This time, we'll start from a source code template using libpcap, which only receives the capture source and the capture filter through parameters. Here you have the source:

	#include <stdio.h>
	#include <signal.h>
	#include <getopt.h>
	#include <pcap.h>
	#include <libntoh.h>

	#define SIZE_ETHERNET 14

	pcap_t *handle;

	void shandler ( int s )
	{
		pcap_close ( handle );
		fprintf ( stderr , "\n\n" );
		exit ( s );
	}

	int main ( int argc , char *argv[] )
	{
		/* parameters parsing */
		int c;

		/* pcap */
		char 			errbuf[PCAP_ERRBUF_SIZE];
		struct bpf_program 	fp;
		char 			filter_exp[] = "ip";
		char 			*source = 0;
		char 			*filter = filter_exp;
		const unsigned char 	*packet = 0;
		struct pcap_pkthdr 	header;


		fprintf( stderr, "\n[i] libntoh version: %s\n", ntoh_version() );

		if ( argc < 3 )
		{
			fprintf( stderr, "\n[+] Usage: %s <options>\n", argv[0] );
			fprintf( stderr, "\n+ Options:" );
			fprintf( stderr, "\n\t-i | --iface <val> -----> Interface to read packets from" );
			fprintf( stderr, "\n\t-f | --file <val> ------> File path to read packets from" );
			fprintf( stderr, "\n\t-F | --filter <val> ----> Capture filter (must contain \"tcp\" or \"ip\")\n\n" );
			exit( 1 );
		}

		/* check parameters */
		while ( 1 )
		{
			int option_index = 0;
			static struct option long_options[] =
			{
			{ "iface" , 1 , 0 , 'i' } ,
			{ "file" , 1 , 0 , 'f' } ,
			{ "filter" , 1 , 0 , 'F' } ,
			{ 0 , 0 , 0 , 0 } };

			if ( ( c = getopt_long( argc, argv, "i:f:F:", long_options, &option_index ) ) < 0 )
				break;

			switch ( c )
			{
				case 'i':
					source = optarg;
					handle = pcap_open_live( optarg, 65535, 1, 0, errbuf );
					break;

				case 'f':
					source = optarg;
					handle = pcap_open_offline( optarg, errbuf );
					break;

				case 'F':
					filter = optarg;
					break;

				default:
					if ( handle != 0 )
						pcap_close ( handle );
					exit ( -1 );
			}
		}

		if ( !handle )
		{
			fprintf( stderr, "\n[e] Error loading %s: %s\n", source, errbuf );
			exit( -2 );
		}

		if ( pcap_compile( handle, &fp, filter, 0, 0 ) < 0 )
		{
			fprintf( stderr, "\n[e] Error compiling filter \"%s\": %s\n\n", filter, pcap_geterr( handle ) );
			pcap_close( handle );
			exit( -3 );
		}

		if ( pcap_setfilter( handle, &fp ) < 0 )
		{
			fprintf( stderr, "\n[e] Cannot set filter \"%s\": %s\n\n", filter, pcap_geterr( handle ) );
			pcap_close( handle );
			exit( -4 );
		}
		pcap_freecode( &fp );

		/* verify datalink */
		if ( pcap_datalink( handle ) != DLT_EN10MB )
		{
			fprintf ( stderr , "\n[e] libntoh is independent from link layer, but this example only works with ethernet link layer\n");
			pcap_close ( handle );
			exit ( -5 );
		}

		signal ( SIGINT , &shandler );

		/* capture starts */
		while ( ( packet = pcap_next( handle, &header ) ) != 0 )
		{
			fprintf ( stderr , "\nGot a packet!");
		}

		shandler(0);
		//dummy return
		return 0;
	}

Now try to compile it (no errors should appear):

$ gcc example.c -o example -Wall -lpcap $(pkg-config ntoh --cflags --libs)

Let's try it:

	$ sudo ./example -i eth0 
	[sudo] password for sch3m4: 

	[i] libntoh version: 0.2a

	Got a packet!
	Got a packet!
	Got a packet!
	Got a packet!
	Got a packet!
	Got a packet!^C

	$ 

Here starts the "libntoh Development Lesson" ;-)

***

### _Preface_

The main difference between libntoh and others, is the concept of "session". A session can be understood has a "container" to store streams. Here you can be asking why a session and not a global data structure to store the streams, right? Well, the principal motivation to introduce this concept is that different sessions will have different parameters. The relation between sessions and streams is an "1...n" relation.

Session ---- 1........n ---- Streams

Q: Differents sessions can have differents parameters?

A: I mean the parameters explained in "Custom compilation" page in this wiki. And yes, you can specify them at compilation time and in execution time!

**IMPORTANT:** We will always require at least **ONE** session

Once you have a session, you will be able do the following actions through libntoh:

* IPv4 Fragments/Flows:
    * Create a flow
    * Find a flow
    * Delete a flow
    * Add a fragment to his flow
    * Count flows
    * Get defragmented IPv4 datagrams

* TCP Segments/Streams:
    * Create a stream
    * Find a stream
    * Delete a stream
    * Add a segment to his stream
    * Count streams
    * Get the status of a stream
    * Get the offset of a segment in the stream
    * Set the correct offset of a file descriptor to write the segment
    * Get reassembled TCP streams

All the steps above will be explained in this section.