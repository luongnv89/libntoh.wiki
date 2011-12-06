### _Dependencies_

To successfully compile libntoh you only need **gcc**, **make**, **cmake**, **pkg-config** and **libpthread-dev**.

Debian-like OS:

`$ sudo apt-get install cmake libpthread-dev gcc make build-essential pkg-config`

If you want to generate the source code documentation, you will also need **doxygen**:

`$ sudo apt-get install doxygen`

**Note:** _pkg-config isn_'t really needed but it helps. (See _"ntohexample" compilation_)


***

### _Libntoh compilation and installation instructions_

Once you have downloaded the source code, go into "libntoh" directory and type the following:

	$ mkdir build
	$ cd build
	$ cmake ..
	$ make
	$ sudo make install

The above commands will install libntoh under "/usr/local" prefix. If you want it to be installed in a different prefix (like /usr), you can do it by defining _**CMAKE_INSTALL_PREFIX**_ when calling to cmake:

`$ cmake .. -DCMAKE_INSTALL_PREFIX=/usr`


***

### _"ntohexample" compilation_

Once you have installed libntoh in your system, you are ready to compile the first libntoh example (placed in the same directory and at the same level of the above "libntoh" directory).

In this case, you have a helper script which basically verifies that you have all the needed tools installed, and also adds "/usr/local" to _**PKG_CONFIG_PATH**_. So you only need to run this script:

	$ ./build
	[i] pkg-config found: /usr/bin/pkg-config
	[i] cmake found: /usr/bin/cmake
	[i] make found: /usr/bin/make
	[i] PKG_CONFIG_PATH set to: /usr/local/lib/pkgconfig

	-- The C compiler identification is GNU
	-- The CXX compiler identification is GNU
	-- Check for working C compiler: /usr/bin/gcc
	-- Check for working C compiler: /usr/bin/gcc -- works
	-- Detecting C compiler ABI info
	-- Detecting C compiler ABI info - done
	-- Check for working CXX compiler: /usr/bin/c++
	-- Check for working CXX compiler: /usr/bin/c++ -- works
	-- Detecting CXX compiler ABI info
	-- Detecting CXX compiler ABI info - done
	-- Looking for include files CMAKE_HAVE_PTHREAD_H
	-- Looking for include files CMAKE_HAVE_PTHREAD_H - found
	-- Looking for pthread_create in pthreads
	-- Looking for pthread_create in pthreads - not found
	-- Looking for pthread_create in pthread
	-- Looking for pthread_create in pthread - found
	-- Found Threads: TRUE 
	-- checking for module ntoh
	--   found ntoh, version 0.3a
	-- Configuring done
	-- Generating done
	-- Build files have been written to: /(...)/example/build
	Scanning dependencies of target ntohexample
	[100%] Building C object CMakeFiles/ntohexample.dir/example.c.o
	Linking C executable ntohexample
	[100%] Built target ntohexample	
	$ ./build/ntohexample 

	###########################
	#     libntoh Example     #
	# ----------------------- #
	# Written by Chema Garcia #
	# ----------------------- #
	#    http://opensec.es    #
	#    sch3m4@opensec.es    #
	#    sch3m4@brutalsec.net #
	###########################

	[i] libntoh version: 0.3a

	[+] Usage: ./build/ntohexample <options>

	+ Options:
		-i | --iface <val> -----> Interface to read packets from
		-f | --file <val> ------> File path to read packets from
		-F | --filter <val> ----> Capture filter (must contain "tcp" or "ip")