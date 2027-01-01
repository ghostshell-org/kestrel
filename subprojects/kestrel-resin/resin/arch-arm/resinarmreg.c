/*
 * Copyright (C) 2015-2022 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "resinarmreg.h"

void
resin_arm_reg_describe (arm_reg reg,
                      ResinArmRegInfo * ri)
{
  if (reg >= ARM_REG_R0 && reg <= ARM_REG_R12)
  {
    ri->meta = RESIN_ARM_MREG_R0 + (reg - ARM_REG_R0);
    ri->width = 32;
    ri->index = ri->meta - RESIN_ARM_MREG_R0;
  }
  else if (reg == ARM_REG_SP)
  {
    ri->meta = RESIN_ARM_MREG_SP;
    ri->width = 32;
    ri->index = ri->meta - RESIN_ARM_MREG_R0;
  }
  else if (reg == ARM_REG_LR)
  {
    ri->meta = RESIN_ARM_MREG_LR;
    ri->width = 32;
    ri->index = ri->meta - RESIN_ARM_MREG_R0;
  }
  else if (reg == ARM_REG_PC)
  {
    ri->meta = RESIN_ARM_MREG_PC;
    ri->width = 32;
    ri->index = ri->meta - RESIN_ARM_MREG_R0;
  }
  else if (reg >= ARM_REG_S0 && reg <= ARM_REG_S31)
  {
    ri->meta = RESIN_ARM_MREG_S0 + (reg - ARM_REG_S0);
    ri->width = 32;
    ri->index = ri->meta - RESIN_ARM_MREG_S0;
  }
  else if (reg >= ARM_REG_D0 && reg <= ARM_REG_D31)
  {
    ri->meta = RESIN_ARM_MREG_D0 + (reg - ARM_REG_D0);
    ri->width = 64;
    ri->index = ri->meta - RESIN_ARM_MREG_D0;
  }
  else if (reg >= ARM_REG_Q0 && reg <= ARM_REG_Q15)
  {
    ri->meta = RESIN_ARM_MREG_Q0 + (reg - ARM_REG_Q0);
    ri->width = 128;
    ri->index = ri->meta - RESIN_ARM_MREG_Q0;
  }
  else
  {
    g_assert_not_reached ();
  }
}
