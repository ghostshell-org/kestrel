	.section .rodata, "a"
	.balign 16
	.globl kestrel_agent_image_start
kestrel_agent_image_start:
	.incbin KESTREL_AGENT_IMAGE
	.globl kestrel_agent_image_end
kestrel_agent_image_end:
