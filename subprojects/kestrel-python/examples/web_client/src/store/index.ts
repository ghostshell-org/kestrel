import Vue from 'vue';
import Vuex from 'vuex';

import kestrel from './modules/kestrel';
import kestrelBus from './plugins/kestrel';

Vue.use(Vuex);

export default new Vuex.Store({
  modules: {
    kestrel
  },
  plugins: [
    kestrelBus()
  ]
});
